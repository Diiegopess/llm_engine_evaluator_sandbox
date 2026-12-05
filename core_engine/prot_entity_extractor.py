"""Extractor desacoplado de entidades FortiOS: resuelve bloques AST, filtros, sintéticos y defaults."""

from functools import lru_cache
import json
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from core_engine.prot_models import AuditRule, BackupMetadata
from core_engine.prot_topology import TopologyInspector


@lru_cache(maxsize=128)
def _parse_version(raw: str) -> Optional[Version]:
    clean = raw.strip().lstrip("vV").split(",", 1)[0].split("-", 1)[0]
    try:
        return Version(clean)
    except InvalidVersion:
        return None


@lru_cache(maxsize=128)
def _parse_specifier(constraint: str) -> Optional[SpecifierSet]:
    try:
        return SpecifierSet(constraint.strip())
    except Exception:
        return None


def matches_version(actual: Optional[str], constraint: Optional[str]) -> bool:
    if not constraint or constraint.strip() == "*":
        return True
    if not actual:
        return False
    ver = _parse_version(str(actual))
    spec = _parse_specifier(str(constraint))
    if ver is not None and spec is not None:
        return ver in spec
    return str(constraint).strip() in str(actual)


class EntityExtractor:
    """Extrae y normaliza únicamente los datos necesarios de una entidad desde el AST."""

    def __init__(self, sections_path: Optional[Path] = None) -> None:
        self.sections_profile: Dict[str, Any] = {}
        if sections_path and sections_path.exists():
            with sections_path.open("r", encoding="utf-8") as f:
                raw_entities = json.load(f).get("entities", {})
                self.sections_profile = {
                    str(k).strip().lstrip("/").lower(): v for k, v in raw_entities.items()
                }

    def get_entity_config(self, entity_key: str) -> Dict[str, Any]:
        clean = entity_key.strip().lstrip("/").lower()
        return self.sections_profile.get(clean, {})

    def collect_required_cli_blocks(self, rules: List[AuditRule]) -> Set[str]:
        """Devuelve los bloques CLI mínimos a parsear del .conf para un conjunto de reglas."""
        blocks: Set[str] = {"vdom", "global"}
        for rule in rules:
            target_entities = list(rule.entities) if rule.entities else [rule.entity]
            pre_ent = rule.precondition.get("__entity__")
            if pre_ent:
                target_entities.append(str(pre_ent))

            for ent in target_entities:
                if not ent:
                    continue
                cfg = self.get_entity_config(ent)
                for cmd in cfg.get("cli_commands", []):
                    blocks.add(str(cmd).replace("config ", "").strip().lower())
                for dep in cfg.get("depends_on_cli", []):
                    blocks.add(str(dep).replace("config ", "").strip().lower())
                if not cfg.get("synthetic_handler"):
                    blocks.add(ent.replace("/", " ").lower())
        return blocks

    def resolve_applicable_defaults(self, entity_key: str, fw_version: str) -> Dict[str, Any]:
        """Devuelve un diccionario plano con los valores por defecto aplicables al firmware."""
        cfg = self.get_entity_config(entity_key)
        resolved: Dict[str, Any] = {}
        for entry in cfg.get("defaults", []):
            if not isinstance(entry, dict):
                continue
            constraint = entry.get("version_constraint", "*")
            if matches_version(fw_version, constraint):
                values = entry.get("values", {})
                if isinstance(values, dict):
                    resolved.update(values)
        return resolved

    def resolve_field_aliases(self, entity_key: str, target_fields: List[str]) -> Dict[str, List[str]]:
        cfg = self.get_entity_config(entity_key)
        all_aliases = cfg.get("field_aliases", {})
        if not isinstance(all_aliases, dict):
            return {}
        if not target_fields:
            return all_aliases
        wanted = set(target_fields) | {"name"}
        return {k: v for k, v in all_aliases.items() if k in wanted}

    @staticmethod
    def _find_section(node: Any, block_names: List[str]) -> Optional[Any]:
        if not isinstance(node, (dict, list)):
            return None
        targets = {b.lower().strip() for b in block_names if b.strip()}
        compact_targets = {t.replace(" ", "") for t in targets}

        if isinstance(node, dict):
            for key, val in node.items():
                k_low = str(key).lower().strip()
                if k_low in targets or k_low.replace(" ", "") in compact_targets:
                    return val
            for val in node.values():
                found = EntityExtractor._find_section(val, block_names)
                if found is not None:
                    return found
        elif isinstance(node, list):
            for item in node:
                found = EntityExtractor._find_section(item, block_names)
                if found is not None:
                    return found
        return None

    @staticmethod
    def _filter_vdom_items(data: Any, vdom_name: str) -> Any:
        def belongs(item: Any) -> bool:
            if not isinstance(item, dict):
                return True
            owner = item.get("vdom")
            if owner is None or owner == "":
                return True
            return str(owner).strip().lower() == vdom_name.strip().lower()

        if isinstance(data, list):
            return [x for x in data if belongs(x)]
        if isinstance(data, dict) and "vdom" in data:
            return dict(data) if belongs(data) else {}
        return data

    @staticmethod
    def _matches_where(record: Dict[str, Any], where: Dict[str, Any], defaults: Dict[str, Any]) -> bool:
        """Evalúa condiciones simples clave-valor (soporta 'campo' y 'campo !=')."""
        for raw_k, expected in where.items():
            if raw_k == "__entity__":
                continue
            negate = raw_k.strip().endswith("!=")
            field_name = raw_k.replace("!=", "").strip()
            actual = record.get(field_name, defaults.get(field_name))

            if isinstance(expected, list):
                expected_norm = [str(x).lower() for x in expected]
                matched = str(actual).lower() in expected_norm if actual is not None else False
            else:
                matched = str(actual).lower() == str(expected).lower() if actual is not None else False

            if negate and matched:
                return False
            if not negate and not matched:
                return False
        return True

    @staticmethod
    def _extract_wan_interfaces(
        interfaces: List[Dict[str, Any]],
        routes: List[Dict[str, Any]],
        sdwan_data: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        default_gateways: Set[str] = set()
        for r in routes:
            if not isinstance(r, dict):
                continue
            if str(r.get("status", "enable")).lower() == "disable":
                continue
            if str(r.get("blackhole", "disable")).lower() == "enable":
                continue

            raw_dst = r.get("dst", r.get("destination"))
            if raw_dst is None:
                is_default = True
            elif isinstance(raw_dst, list):
                is_default = (
                    len(raw_dst) >= 2
                    and str(raw_dst[0]) == "0.0.0.0"
                    and str(raw_dst[1]) == "0.0.0.0"
                )
            else:
                is_default = str(raw_dst).strip() in ("0.0.0.0 0.0.0.0", "0.0.0.0/0", "")

            if is_default:
                dev = r.get("device") or r.get("interface") or r.get("dev")
                if dev:
                    default_gateways.add(str(dev).strip().strip('"\'').lower())

        sdwan_members: Set[str] = set()
        if any(gw in ("sdwan", "virtual-wan-link") or "sdwan" in gw for gw in default_gateways):
            if isinstance(sdwan_data, dict):
                members_block = sdwan_data.get("members", sdwan_data.get("results", []))
                if isinstance(members_block, dict):
                    members_list = members_block.get("results", [])
                    if not isinstance(members_list, list):
                        members_list = [v for v in members_block.values() if isinstance(v, dict)]
                elif isinstance(members_block, list):
                    members_list = members_block
                else:
                    members_list = []

                for m in members_list:
                    if isinstance(m, dict) and m.get("interface"):
                        sdwan_members.add(str(m["interface"]).strip().strip('"\'').lower())

        wan_list: List[Dict[str, Any]] = []
        for iface in interfaces:
            if not isinstance(iface, dict):
                continue
            name = str(iface.get("name", "")).strip().strip('"\'').lower()
            role = str(iface.get("role", iface.get("interface-role", ""))).lower()
            if name in default_gateways or name in sdwan_members or role == "wan":
                wan_list.append(iface)

        return wan_list

    def _extract_synthetic(
        self,
        synthetic_key: str,
        scope_ast: Dict[str, Any],
        full_tree: Dict[str, Any],
        raw_text: str,
        metadata: Optional[BackupMetadata],
        scope_name: str,
        is_global: bool,
    ) -> Any:
        if synthetic_key == "system_status":
            return {
                "version": metadata.version if metadata else "unknown",
                "model": metadata.model if metadata else "FortiGate",
                "build": metadata.build if metadata else None,
                "hostname": TopologyInspector.inspect_hostname(raw_text, fallback_tree=full_tree),
            }

        if synthetic_key == "wan_interface":
            intf_section = self._find_section(scope_ast, ["system interface"])
            if intf_section is None and not is_global:
                intf_section = self._find_section(full_tree.get("global", full_tree), ["system interface"])

            all_interfaces = (
                intf_section.get("results", [])
                if isinstance(intf_section, dict)
                else (intf_section if isinstance(intf_section, list) else [])
            )
            if not is_global and isinstance(all_interfaces, list):
                all_interfaces = self._filter_vdom_items(all_interfaces, scope_name)

            routes_node = self._find_section(scope_ast, ["router static"]) or self._find_section(
                full_tree, ["router static"]
            )
            if isinstance(routes_node, dict):
                routes_list = routes_node.get("results", [])
                if not isinstance(routes_list, list):
                    routes_list = [v for v in routes_node.values() if isinstance(v, dict)]
            elif isinstance(routes_node, list):
                routes_list = routes_node
            else:
                routes_list = []

            sdwan_node = self._find_section(scope_ast, ["system sdwan"]) or self._find_section(
                full_tree, ["system sdwan"]
            )
            sdwan_dict = sdwan_node if isinstance(sdwan_node, dict) else None

            wan_interfaces = self._extract_wan_interfaces(
                interfaces=all_interfaces,
                routes=routes_list,
                sdwan_data=sdwan_dict,
            )
            if not wan_interfaces:
                return {
                    "status": "unavailable",
                    "reason": "No se detectaron interfaces WAN vinculadas a rutas por defecto o rol WAN.",
                }
            return wan_interfaces

        return None

    def _resolve_raw_entity(
        self,
        entity_key: str,
        scope_ast: Dict[str, Any],
        full_tree: Dict[str, Any],
        raw_text: str,
        metadata: Optional[BackupMetadata],
        scope_name: str,
        is_global: bool,
    ) -> Any:
        cfg = self.get_entity_config(entity_key)
        synthetic_key = cfg.get("synthetic_handler")
        if synthetic_key:
            return self._extract_synthetic(
                synthetic_key=synthetic_key,
                scope_ast=scope_ast,
                full_tree=full_tree,
                raw_text=raw_text,
                metadata=metadata,
                scope_name=scope_name,
                is_global=is_global,
            )

        block_names = [
            str(cmd).replace("config ", "").strip()
            for cmd in cfg.get("cli_commands", [])
        ]
        fallback_block = entity_key.replace("/", " ").strip()
        if fallback_block and fallback_block not in block_names:
            block_names.append(fallback_block)

        raw_data = self._find_section(scope_ast, block_names)
        if raw_data is None and not is_global:
            raw_data = self._find_section(full_tree.get("global", {}), block_names)
        if raw_data is not None and not is_global:
            raw_data = self._filter_vdom_items(raw_data, scope_name)
        return raw_data

    @staticmethod
    def _project_fields(data: Any, fields: List[str], aliases: Dict[str, List[str]]) -> Any:
        if not fields:
            return data

        allowed_keys: Set[str] = {"name", "id", "policyid"}
        for f in fields:
            allowed_keys.add(f)
            for alias in aliases.get(f, []):
                allowed_keys.add(alias)

        def filter_record(rec: Dict[str, Any]) -> Dict[str, Any]:
            projected = {k: v for k, v in rec.items() if k in allowed_keys}
            return projected if projected else rec

        if isinstance(data, dict):
            if "results" in data and isinstance(data["results"], list):
                return {
                    **data,
                    "results": [
                        filter_record(item) if isinstance(item, dict) else item
                        for item in data["results"]
                    ],
                }
            return filter_record(data)

        if isinstance(data, list):
            return [filter_record(item) if isinstance(item, dict) else item for item in data]

        return data

    @staticmethod
    def _merge_defaults_and_unwrap(
        data: Any,
        target_fields: List[str],
        defaults: Dict[str, Any],
    ) -> Tuple[Any, List[str]]:
        """
        1. Desempaqueta colecciones de 1 solo registro a un diccionario plano.
        2. Pre-fusiona valores por defecto únicamente para target_fields ausentes en el AST.
        """
        defaulted_fields: Set[str] = set()
        relevant_defaults = {
            k: v for k, v in defaults.items() if not target_fields or k in target_fields
        }

        def apply_to_record(rec: Dict[str, Any]) -> Dict[str, Any]:
            merged = dict(rec)
            for k, v in relevant_defaults.items():
                if k not in merged or merged[k] is None:
                    merged[k] = v
                    defaulted_fields.add(k)
            return merged

        # Desempaquetar lista o wrapper 'results' de 1 elemento
        if isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict):
            return apply_to_record(data[0]), sorted(defaulted_fields)

        if isinstance(data, dict) and isinstance(data.get("results"), list):
            items = data["results"]
            if len(items) == 1 and not data.get("truncated", False) and isinstance(items[0], dict):
                return apply_to_record(items[0]), sorted(defaulted_fields)
            return (
                {
                    **data,
                    "results": [
                        apply_to_record(item) if isinstance(item, dict) else item
                        for item in items
                    ],
                },
                sorted(defaulted_fields),
            )

        if isinstance(data, dict) and data.get("status") not in ("unavailable", "not_present_in_config"):
            return apply_to_record(data), sorted(defaulted_fields)

        if isinstance(data, list):
            return (
                [apply_to_record(item) if isinstance(item, dict) else item for item in data],
                sorted(defaulted_fields),
            )

        return data, sorted(defaulted_fields)

    @staticmethod
    def _trim(data: Any, max_items: int = 8, max_str_len: int = 240) -> Any:
        if isinstance(data, list):
            if len(data) == 1:
                return EntityExtractor._trim(data[0], max_items, max_str_len)
            return {
                "results": [EntityExtractor._trim(x, max_items, max_str_len) for x in data[:max_items]],
                "total_items": len(data),
                "truncated": len(data) > max_items,
            }
        if isinstance(data, dict):
            trimmed: Dict[str, Any] = {}
            for k, v in data.items():
                if isinstance(v, str) and len(v) > max_str_len:
                    trimmed[k] = v[:max_str_len] + "...(truncado)"
                elif isinstance(v, list) and len(v) > max_items:
                    trimmed[k] = {
                        "items": [EntityExtractor._trim(x, max_items, max_str_len) for x in v[:max_items]],
                        "total_items": len(v),
                        "truncated": True,
                    }
                elif isinstance(v, (dict, list)):
                    trimmed[k] = EntityExtractor._trim(v, max_items, max_str_len)
                else:
                    trimmed[k] = v
            return trimmed
        return data

    def extract_for_rule(
        self,
        rule: AuditRule,
        scope_ast: Dict[str, Any],
        full_tree: Dict[str, Any],
        raw_text: str,
        metadata: Optional[BackupMetadata],
        scope_name: str,
        is_global: bool,
        max_items: int = 8,
    ) -> Dict[str, Any]:
        """Extrae el fragmento limpio, pre-fusiona defaults, desempaqueta 1-elemento y mide extract_ms."""
        t0 = time.perf_counter()
        fw_version = metadata.version if metadata else "7.2.x"

        # 1. Validar precondición determinista si existe
        if rule.precondition:
            pre_entity = str(rule.precondition.get("__entity__") or rule.entity)
            pre_defaults = self.resolve_applicable_defaults(pre_entity, fw_version)
            pre_data = self._resolve_raw_entity(
                pre_entity, scope_ast, full_tree, raw_text, metadata, scope_name, is_global
            )
            pre_rec = pre_data if isinstance(pre_data, dict) else {}
            if not self._matches_where(pre_rec, rule.precondition, pre_defaults):
                return {
                    "extract_ms": round((time.perf_counter() - t0) * 1000, 2),
                    "defaulted_fields": [],
                    "ast_fragment": {
                        "status": "unavailable",
                        "reason": f"Precondición no cumplida en '{pre_entity}'.",
                    },
                }

        # 2. Reglas multi-entidad (ej. CIS-FGT-8.3.1)
        if len(rule.entities) > 1:
            combined_fragment: Dict[str, Any] = {}
            all_defaulted: Set[str] = set()
            any_present = False
            for ent in rule.entities:
                ent_defaults = self.resolve_applicable_defaults(ent, fw_version)
                ent_aliases = self.resolve_field_aliases(ent, rule.fields)
                raw_ent = self._resolve_raw_entity(
                    ent, scope_ast, full_tree, raw_text, metadata, scope_name, is_global
                )
                if raw_ent is not None:
                    any_present = True
                    projected = self._project_fields(raw_ent, rule.fields, ent_aliases)
                    trimmed = self._trim(projected, max_items=max_items)
                    unwrapped, def_fields = self._merge_defaults_and_unwrap(
                        trimmed, rule.fields, ent_defaults
                    )
                    combined_fragment[ent] = unwrapped
                    all_defaulted.update(f"{ent}.{df}" for df in def_fields)
                else:
                    combined_fragment[ent] = {"status": "not_present_in_config"}

            return {
                "extract_ms": round((time.perf_counter() - t0) * 1000, 2),
                "defaulted_fields": sorted(all_defaulted),
                "ast_fragment": combined_fragment if any_present else {"status": "not_present_in_config"},
            }

        # 3. Regla de entidad única
        defaults = self.resolve_applicable_defaults(rule.entity, fw_version)
        aliases = self.resolve_field_aliases(rule.entity, rule.fields)
        raw_data = self._resolve_raw_entity(
            rule.entity, scope_ast, full_tree, raw_text, metadata, scope_name, is_global
        )

        if raw_data is None:
            return {
                "extract_ms": round((time.perf_counter() - t0) * 1000, 2),
                "defaulted_fields": [],
                "ast_fragment": {"status": "not_present_in_config"},
            }

        # Aplicar pre-filtro 'where' si existe
        if rule.where:
            if isinstance(raw_data, dict) and isinstance(raw_data.get("results"), list):
                filtered_items = [
                    item
                    for item in raw_data["results"]
                    if isinstance(item, dict) and self._matches_where(item, rule.where, defaults)
                ]
                if not filtered_items:
                    return {
                        "extract_ms": round((time.perf_counter() - t0) * 1000, 2),
                        "defaulted_fields": [],
                        "ast_fragment": {
                            "status": "unavailable",
                            "reason": f"Ningún elemento en '{rule.entity}' cumple el filtro previo {rule.where}.",
                        },
                    }
                raw_data = {**raw_data, "results": filtered_items}
            elif isinstance(raw_data, list):
                filtered_items = [
                    item
                    for item in raw_data
                    if isinstance(item, dict) and self._matches_where(item, rule.where, defaults)
                ]
                if not filtered_items:
                    return {
                        "extract_ms": round((time.perf_counter() - t0) * 1000, 2),
                        "defaulted_fields": [],
                        "ast_fragment": {
                            "status": "unavailable",
                            "reason": f"Ningún elemento en '{rule.entity}' cumple el filtro previo {rule.where}.",
                        },
                    }
                raw_data = filtered_items

        projected = self._project_fields(raw_data, rule.fields, aliases)
        trimmed = self._trim(projected, max_items=max_items)
        ast_fragment, defaulted_fields = self._merge_defaults_and_unwrap(
            trimmed, rule.fields, defaults
        )

        return {
            "extract_ms": round((time.perf_counter() - t0) * 1000, 2),
            "defaulted_fields": defaulted_fields,
            "ast_fragment": ast_fragment,
        }