"""Inspección ligera de metadatos, VDOMs y ámbitos válidos en backups de FortiOS."""

import re
from typing import Any, Dict, List, Optional, Tuple

from core_engine.prot_models import BackupMetadata


class TopologyInspector:
    """Detecta versión, modelo, VDOMs y ámbitos ('global' / VDOM) sin construir todo el AST."""

    DEFAULT_VDOM = "root"
    GLOBAL_SCOPE = "global"

    def inspect_metadata(self, raw_text: str) -> BackupMetadata:
        meta = BackupMetadata()
        has_vdom = False
        has_global = False

        for idx, line in enumerate(raw_text.splitlines()):
            if idx < 50:
                if line.startswith("#config-version="):
                    meta.has_header = True
                    match = re.search(r"#config-version=([A-Za-z0-9_-]+)-(\d+\.\d+\.\d+)", line)
                    if match:
                        meta.model = match.group(1)
                        meta.version = match.group(2)
                    b_match = re.search(r"build(\d+)", line)
                    if b_match:
                        meta.build = b_match.group(1)
                    meta.vdom_enabled = "vdom=1" in line
                elif line.startswith("#global_vdom="):
                    meta.has_header = True
                    meta.is_global_dump = "#global_vdom=1" in line
                    vd_match = re.search(r"vd_name=([^/\r\n:\s]+)", line)
                    if vd_match:
                        meta.vd_name = vd_match.group(1).strip()

            stripped = line.strip()
            if stripped == "config vdom":
                has_vdom = True
            elif stripped == "config global":
                has_global = True

        meta.is_chassis_full = has_vdom and has_global

        if meta.is_chassis_full:
            meta.vdom_enabled = True
            meta.is_global_dump = False
        elif meta.vd_name:
            meta.is_global_dump = False
        elif has_global and not has_vdom:
            meta.is_global_dump = True
        elif not meta.vdom_enabled and not has_global:
            meta.is_global_dump = False

        return meta

    def inspect_vdom_names(self, raw_text: str) -> List[str]:
        meta = self.inspect_metadata(raw_text)
        if meta.vd_name and not meta.is_chassis_full:
            return [meta.vd_name]

        vdoms: List[str] = []
        in_root_vdom_block = False
        depth = 0
        in_multiline_quote = False

        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if in_multiline_quote:
                if line.rstrip().endswith('"') and not line.rstrip().endswith('\\"'):
                    in_multiline_quote = False
                continue

            if stripped.startswith("set "):
                parts = stripped.split(" ", 2)
                val = parts[2].strip() if len(parts) > 2 else ""
                if val.startswith('"') and (len(val) == 1 or not val.endswith('"') or val.endswith('\\"')):
                    in_multiline_quote = True
                continue

            if not in_root_vdom_block:
                if stripped == "config vdom" and depth == 0:
                    in_root_vdom_block = True
                    depth = 1
                elif stripped.startswith("config "):
                    depth += 1
                elif stripped == "end" and depth > 0:
                    depth -= 1
                continue

            if depth == 1 and stripped.startswith("edit "):
                name = stripped.split(" ", 1)[1].strip('"\'')
                if name and name not in vdoms:
                    vdoms.append(name)
            elif stripped.startswith("config "):
                depth += 1
            elif stripped == "end":
                depth -= 1
                if depth == 0:
                    break

        return vdoms if vdoms else [self.DEFAULT_VDOM]

    def detect_evaluation_scopes(self, raw_text: str) -> List[Tuple[str, bool]]:
        meta = self.inspect_metadata(raw_text)

        if meta.is_chassis_full:
            vdom_list = self.inspect_vdom_names(raw_text)
            scopes: List[Tuple[str, bool]] = [(self.GLOBAL_SCOPE, True)]
            for vdom in vdom_list:
                if vdom.lower() != self.GLOBAL_SCOPE:
                    scopes.append((vdom, False))
            return scopes

        if meta.vd_name:
            return [(meta.vd_name, False)]

        if meta.vdom_enabled and meta.is_global_dump:
            return [(self.GLOBAL_SCOPE, True)]

        return [(self.GLOBAL_SCOPE, True), (self.DEFAULT_VDOM, False)]

    @staticmethod
    def inspect_hostname(raw_text: str, fallback_tree: Optional[Dict[str, Any]] = None) -> str:
        if fallback_tree:
            h = (
                fallback_tree.get("global", {}).get("system global", {}).get("hostname")
                or fallback_tree.get("system global", {}).get("hostname")
            )
            if h:
                return str(h)

        match = re.search(
            r"^\s*set\s+hostname\s+[\"']?([^\"'\r\n]+)[\"']?",
            raw_text,
            re.MULTILINE,
        )
        return match.group(1).strip() if match else "FortiGate"

    def get_scope_subtree(
        self,
        tree: Dict[str, Any],
        metadata: BackupMetadata,
        scope_name: str = DEFAULT_VDOM,
        is_global: bool = False,
    ) -> Dict[str, Any]:
        """Devuelve el subárbol AST correspondiente a 'global' o a un VDOM específico."""
        if is_global:
            global_node = tree.get(self.GLOBAL_SCOPE)
            return global_node if isinstance(global_node, dict) else tree

        vdom_container = tree.get("vdom", {})
        results = vdom_container.get("results", []) if isinstance(vdom_container, dict) else []
        match = next(
            (v for v in results if isinstance(v, dict) and str(v.get("name")).lower() == scope_name.lower()),
            None,
        )
        if match and len(match.keys()) > 1:
            return match
        if not metadata.is_chassis_full:
            return tree
        return {}