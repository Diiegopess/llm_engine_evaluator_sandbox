from pathlib import Path
import subprocess
import sys

# Respaldo por si el directorio objetivo no es un repositorio Git
FALLBACK_IGNORED = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "env",
    ".idea",
    ".vscode",
    ".DS_Store",
    "estructura_proyecto.txt",
}

HEADER_PROTOTYPE = """Estructura general del proyecto / prototipo
Nota: Generado automáticamente (respetando .gitignore).

"""


def get_git_tracked_paths(target_dir: Path) -> list[Path] | None:
    """Consulta a Git los archivos rastreados + nuevos no ignorados por .gitignore."""
    try:
        proc = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=target_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        paths = [
            Path(line.strip())
            for line in proc.stdout.splitlines()
            if line.strip() and Path(line.strip()).name != "estructura_proyecto.txt"
        ]
        return paths
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def build_tree_from_paths(rel_paths: list[Path]) -> list[str]:
    """Construye el árbol visual a partir de rutas relativas."""
    tree_map: dict[str, dict] = {}
    for rel_path in rel_paths:
        node = tree_map
        for part in rel_path.parts:
            node = node.setdefault(part, {})

    def render(node: dict, prefix: str = "") -> list[str]:
        lines: list[str] = []
        # Carpetas (nodos con hijos) primero, luego archivos; orden alfabético
        entries = sorted(node.items(), key=lambda kv: (len(kv[1]) == 0, kv[0].lower()))
        total = len(entries)
        for idx, (name, children) in enumerate(entries):
            is_last = idx == total - 1
            connector = "└── " if is_last else "├── "
            is_dir = len(children) > 0
            display_name = f"{name}/" if is_dir else name
            lines.append(f"{prefix}{connector}{display_name}")
            if is_dir:
                extension = "    " if is_last else "│   "
                lines.extend(render(children, prefix + extension))
        return lines

    return render(tree_map)


def build_tree_fallback(dir_path: Path, prefix: str = "") -> list[str]:
    """Recorrido tradicional si la carpeta no tiene Git inicializado."""
    lines: list[str] = []
    try:
        items = [
            item for item in dir_path.iterdir()
            if item.name not in FALLBACK_IGNORED
        ]
    except PermissionError:
        return []

    items.sort(key=lambda p: (not p.is_dir(), p.name.lower()))
    total = len(items)
    for idx, item in enumerate(items):
        is_last = idx == total - 1
        connector = "└── " if is_last else "├── "
        display_name = f"{item.name}/" if item.is_dir() else item.name
        lines.append(f"{prefix}{connector}{display_name}")
        if item.is_dir():
            extension = "    " if is_last else "│   "
            lines.extend(build_tree_fallback(item, prefix + extension))
    return lines


def export_directory_tree(target_dir: Path, output_filename: str, header: str) -> None:
    if not target_dir.exists() or not target_dir.is_dir():
        print(f"Aviso: La ruta '{target_dir}' no es un directorio válido.")
        return

    root_name = target_dir.resolve().name
    git_paths = get_git_tracked_paths(target_dir)

    if git_paths is not None:
        tree_lines = [f"{root_name}/"] + build_tree_from_paths(git_paths)
        source_mode = "Git (.gitignore)"
    else:
        tree_lines = [f"{root_name}/"] + build_tree_fallback(target_dir)
        source_mode = "Sistema de archivos (sin Git)"

    output_path = target_dir / output_filename
    output_path.write_text(header + "\n".join(tree_lines) + "\n", encoding="utf-8")
    print(f"¡Archivo generado con éxito: {output_path} [Modo: {source_mode}]!")


def main() -> None:
    target_path = Path.cwd()
    if len(sys.argv) > 1:
        target_path = Path(sys.argv[1]).resolve()

    export_directory_tree(target_path, "estructura_proyecto.txt", HEADER_PROTOTYPE)


if __name__ == "__main__":
    main()