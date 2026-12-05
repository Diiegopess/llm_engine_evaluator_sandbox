"""Registro extensible de entidades sintéticas derivadas del AST y topología de FortiOS."""

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set

from core_engine.prot_models import BackupMetadata
from core_engine.prot_topology import TopologyInspector


@dataclass(frozen=True)
class SyntheticContext:
    """Contexto inmutable entregado a cada handler sintético."""

    scope_ast: Dict[str, Any]
    full_tree: Dict[str, Any]
    raw_text: str
    metadata: Optional[BackupMetadata]
    scope_name: str
    is_global: bool
    find_section: Callable[[Any, List[str]], Optional[Any]]
    filter_vdom_items: Callable[[Any, str], Any]


SyntheticHandler = Callable[[SyntheticContext], Any]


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


def handle_system_status(ctx: SyntheticContext) -> Dict[str, Any]:
    """Construye el resumen de versión, modelo, build y hostname del equipo."""
    return {
        "version": ctx.metadata.version if ctx.metadata else "unknown",
        "model": ctx.metadata.model if ctx.metadata else "FortiGate",
        "build": ctx.metadata.build if ctx.metadata else None,
        "hostname": TopologyInspector.inspect_hostname(ctx.raw_text, fallback_tree=ctx.full_tree),
    }


def handle_wan_interface(ctx: SyntheticContext) -> Any:
    """Cruza system interface, router static y system sdwan para aislar interfaces WAN."""
    intf_section = ctx.find_section(ctx.scope_ast, ["system interface"])
    if intf_section is None and not ctx.is_global:
        intf_section = ctx.find_section(
            ctx.full_tree.get("global", ctx.full_tree), ["system interface"]
        )

    all_interfaces = (
        intf_section.get("results", [])
        if isinstance(intf_section, dict)
        else (intf_section if isinstance(intf_section, list) else [])
    )
    if not ctx.is_global and isinstance(all_interfaces, list):
        all_interfaces = ctx.filter_vdom_items(all_interfaces, ctx.scope_name)

    routes_node = ctx.find_section(ctx.scope_ast, ["router static"]) or ctx.find_section(
        ctx.full_tree, ["router static"]
    )
    if isinstance(routes_node, dict):
        routes_list = routes_node.get("results", [])
        if not isinstance(routes_list, list):
            routes_list = [v for v in routes_node.values() if isinstance(v, dict)]
    elif isinstance(routes_node, list):
        routes_list = routes_node
    else:
        routes_list = []

    sdwan_node = ctx.find_section(ctx.scope_ast, ["system sdwan"]) or ctx.find_section(
        ctx.full_tree, ["system sdwan"]
    )
    sdwan_dict = sdwan_node if isinstance(sdwan_node, dict) else None

    wan_interfaces = _extract_wan_interfaces(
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


SYNTHETIC_HANDLERS: Dict[str, SyntheticHandler] = {
    "system_status": handle_system_status,
    "wan_interface": handle_wan_interface,
}