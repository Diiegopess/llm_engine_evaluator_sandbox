from pathlib import Path
import sys

# Carpetas o archivos innecesarios que se omitirán en el árbol
IGNORED_PATTERNS = {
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
Nota: Generado automáticamente.

"""


def build_tree(dir_path: Path, prefix: str = "") -> list[str]:
    lines = []
    try:
        items = [
            item for item in dir_path.iterdir()
            if item.name not in IGNORED_PATTERNS
        ]
    except PermissionError:
        return []

    # Carpetas primero, luego archivos, orden alfabético insensible a mayúsculas
    items.sort(key=lambda p: (not p.is_dir(), p.name.lower()))

    total = len(items)
    for idx, item in enumerate(items):
        is_last = (idx == total - 1)
        connector = "└── " if is_last else "├── "
        display_name = f"{item.name}/" if item.is_dir() else item.name

        lines.append(f"{prefix}{connector}{display_name}")

        if item.is_dir():
            extension = "    " if is_last else "│   "
            lines.extend(build_tree(item, prefix + extension))

    return lines


def export_directory_tree(target_dir: Path, output_filename: str, header: str):
    # Corrección: Se usa target_dir de manera consistente
    if not target_dir.exists() or not target_dir.is_dir():
        print(f"Aviso: La ruta '{target_dir}' no es un directorio válido.")
        return

    root_name = target_dir.resolve().name
    tree_lines = [f"{root_name}/"] + build_tree(target_dir)

    with open(output_filename, "w", encoding="utf-8") as f:
        f.write(header)
        f.write("\n".join(tree_lines) + "\n")

    print(f"¡Archivo generado con éxito: {output_filename} (en {target_dir})!")


def main():
    # Opción 1: Escanea la carpeta actual donde ejecutas el script
    target_path = Path.cwd()
    
    # Opción 2 (Opcional): Si pasas una ruta por consola, la usa. Ejemplo: python script.py C:\MiCarpeta
    if len(sys.argv) > 1:
        target_path = Path(sys.argv[1]).resolve()

    export_directory_tree(target_path, "estructura_proyecto.txt", HEADER_PROTOTYPE)


if __name__ == "__main__":
    main()