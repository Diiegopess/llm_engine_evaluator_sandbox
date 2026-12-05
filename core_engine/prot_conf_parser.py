"""Parser puro de FortiOS CLI: convierte bloques config/edit/set en un árbol AST."""

import shlex
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class FortiOSConfParser:
    """Construye el árbol AST en memoria a partir del texto CLI de FortiOS."""

    BLOCK_START = "config "
    ITEM_START = "edit "
    SET_CMD = "set "
    BLOCK_END_TOKENS = frozenset({"end", "next"})
    ROOT_CONTAINERS = frozenset({"vdom", "global"})

    @staticmethod
    def _safe_cast(val: str) -> Union[int, str]:
        if val.isdigit() and (len(val) == 1 or not val.startswith("0")):
            return int(val)
        return val

    def _tokenize_value(self, raw_val: str) -> Any:
        raw_val = raw_val.strip()
        if not raw_val:
            return ""
        try:
            tokens = shlex.split(raw_val)
        except ValueError:
            tokens = raw_val.split()

        if not tokens:
            return ""
        if len(tokens) == 1:
            return self._safe_cast(tokens[0])
        return [self._safe_cast(t) for t in tokens]

    @classmethod
    def _skip_block(cls, lines: List[str], start_idx: int) -> int:
        depth = 1
        i = start_idx
        n = len(lines)
        while i < n and depth > 0:
            stripped = lines[i].strip()
            if stripped.startswith(cls.BLOCK_START):
                depth += 1
            elif stripped == "end":
                depth -= 1
            i += 1
        return i

    @staticmethod
    def _consume_multiline_quoted(
        lines: List[str], start_idx: int, initial_val: str
    ) -> Tuple[int, str]:
        buffer = [initial_val[1:]]
        i = start_idx + 1
        n = len(lines)
        while i < n:
            raw_line = lines[i]
            stripped = raw_line.rstrip()
            if stripped.endswith('"') and not stripped.endswith('\\"'):
                buffer.append(stripped[:-1])
                return i + 1, "\n".join(buffer)
            buffer.append(raw_line)
            i += 1
        return i, "\n".join(buffer)

    @staticmethod
    def _merge_vdom_entries(tree: Dict[str, Any]) -> None:
        """Consolida declaraciones de VDOMs y sus bloques de configuración bajo un único nodo por VDOM."""
        vdom_node = tree.get("vdom")
        if not isinstance(vdom_node, dict) or not isinstance(vdom_node.get("results"), list):
            return

        merged_by_name: Dict[str, Dict[str, Any]] = {}
        ordered_names: List[str] = []

        def ingest_entry(entry: Dict[str, Any]) -> None:
            raw_name = entry.get("name")
            if raw_name is None:
                return
            name_str = str(raw_name)
            key = name_str.lower()

            if key not in merged_by_name:
                merged_by_name[key] = {"name": raw_name}
                ordered_names.append(key)

            for k, v in entry.items():
                if k == "name":
                    continue
                if k == "vdom" and isinstance(v, list):
                    for nested_vdom in v:
                        if isinstance(nested_vdom, dict):
                            ingest_entry(nested_vdom)
                else:
                    merged_by_name[key][k] = v

        for item in vdom_node["results"]:
            if isinstance(item, dict):
                ingest_entry(item)

        vdom_node["results"] = [merged_by_name[k] for k in ordered_names]

    def _parse_block(
        self,
        lines: List[str],
        start_idx: int,
        target_blocks: Optional[Set[str]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        content_dict: Dict[str, Any] = {}
        results_list: List[Dict[str, Any]] = []
        i = start_idx
        n = len(lines)

        while i < n:
            stripped = lines[i].strip()
            if not stripped or stripped.startswith("#"):
                i += 1
                continue

            if stripped in self.BLOCK_END_TOKENS:
                if results_list:
                    content_dict["results"] = results_list
                return i + 1, content_dict

            if stripped.startswith(self.BLOCK_START):
                raw_block = stripped.split(" ", 1)[1].strip('"\'')
                sub_block = raw_block.lower()
                is_container = sub_block in self.ROOT_CONTAINERS

                if target_blocks and not is_container and sub_block not in target_blocks:
                    i = self._skip_block(lines, i + 1)
                    continue

                child_targets = target_blocks if is_container else None
                i, sub_content = self._parse_block(lines, i + 1, target_blocks=child_targets)

                actual_content = (
                    sub_content["results"]
                    if isinstance(sub_content, dict) and list(sub_content.keys()) == ["results"]
                    else sub_content
                )

                if results_list and isinstance(results_list[-1], dict):
                    results_list[-1][raw_block] = actual_content
                else:
                    content_dict[raw_block] = actual_content
                continue

            if stripped.startswith(self.ITEM_START):
                raw_name = stripped.split(" ", 1)[1].strip('"\'')
                i, item_content = self._parse_block(lines, i + 1, target_blocks=target_blocks)
                item_content["name"] = self._safe_cast(raw_name)
                results_list.append(item_content)
                continue

            if stripped.startswith(self.SET_CMD):
                parts = stripped.split(" ", 2)
                if len(parts) >= 2:
                    key = parts[1].strip()
                    val = parts[2].strip() if len(parts) > 2 else ""

                    if val.startswith('"') and (
                        len(val) == 1 or not val.endswith('"') or val.endswith('\\"')
                    ):
                        i, parsed_val = self._consume_multiline_quoted(lines, i, val)
                    else:
                        parsed_val = self._tokenize_value(val) if val else True
                        i += 1

                    if results_list and isinstance(results_list[-1], dict):
                        results_list[-1][key] = parsed_val
                    else:
                        content_dict[key] = parsed_val
                else:
                    i += 1
                continue

            i += 1

        if results_list:
            content_dict["results"] = results_list
        return i, content_dict

    def parse_tree(
        self, raw_text: str, target_blocks: Optional[Set[str]] = None
    ) -> Tuple[Dict[str, Any], float]:
        """Parsea el backup completo o solo los bloques solicitados. Devuelve (ast, elapsed_ms)."""
        t_start = time.perf_counter()
        lines = [line.rstrip("\r\n") for line in raw_text.splitlines()]
        n = len(lines)

        tree: Dict[str, Any] = {}
        i = 0
        clean_targets = {b.lower().strip() for b in target_blocks if b.strip()} if target_blocks else None

        while i < n:
            stripped = lines[i].strip()
            if stripped.startswith(self.BLOCK_START):
                block_name = stripped.split(" ", 1)[1].strip('"\'')
                block_key = block_name.lower()
                is_root = block_key in self.ROOT_CONTAINERS

                if clean_targets and not is_root and block_key not in clean_targets:
                    i = self._skip_block(lines, i + 1)
                    continue

                child_targets = clean_targets if is_root else None
                i, block_content = self._parse_block(lines, i + 1, target_blocks=child_targets)

                if (
                    block_name in tree
                    and isinstance(tree[block_name], dict)
                    and isinstance(block_content, dict)
                ):
                    if isinstance(tree[block_name].get("results"), list) and isinstance(
                        block_content.get("results"), list
                    ):
                        tree[block_name]["results"].extend(block_content["results"])
                    else:
                        tree[block_name].update(block_content)
                else:
                    tree[block_name] = block_content
            else:
                i += 1

        self._merge_vdom_entries(tree)
        elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
        return tree, elapsed_ms