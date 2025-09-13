# neon.py
import argparse, sys
from rich.console import Console
from rich.table import Table

from core.detect import detect
from core.scoring import language_score
from core.pipeline import run_recipe
from core.registry import REGISTRY, load_plugins  # <-- dynamic loader


BANNER = r"""
███╗   ██╗███████╗ ██████╗ ███╗   ██╗
████╗  ██║██╔════╝██╔═══██╗████╗  ██║
██╔██╗ ██║█████╗  ██║   ██║██╔██╗ ██║
██║╚██╗██║██╔══╝  ██║   ██║██║╚██╗██║
██║ ╚████║███████╗╚██████╔╝██║ ╚████║
╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝
        4 R 3 S :  N e o n   D o m i n i o n
"""

console = Console()

def read_data(s, file):
    if s is not None:
        return s.encode()
    if file:
        return open(file, "rb").read()
    return sys.stdin.buffer.read()

def cmd_list():
    table = Table(title="Registered Plugins")
    table.add_column("Name")
    table.add_column("Kind")
    table.add_column("Hints")
    for name, meta in sorted(REGISTRY.items()):
        table.add_row(name, meta["kind"], ", ".join(meta["hints"]))
    console.print(table)

def cmd_run(recipe, s, f):
    data = read_data(s, f)
    out = run_recipe(recipe, data)
    sys.stdout.buffer.write(out)

def cmd_detect(s, f):
    data = read_data(s, f)
    guesses = detect(data)
    if not guesses:
        console.print("[yellow]No strong signatures. Try simple recipes like hex|b64 or double b64.[/yellow]")
        return
    t = Table(title="Detection Guesses")
    t.add_column("Rank", justify="right")
    t.add_column("Plugin")
    t.add_column("Conf")
    t.add_column("Suggested")
    for i, g in enumerate(guesses, 1):
        t.add_row(str(i), g["name"], f"{g['confidence']:.2f}", g["suggest"])
    console.print(t)

def try_recipe(recipe: str, data: bytes):
    try:
        out = run_recipe(recipe, data)
        return recipe, out, language_score(out)
    except Exception:
        return recipe, b"", float("-inf")

def cmd_autosolve(s, f, top: int):
    data = read_data(s, f)
    guesses = detect(data)

    # Base candidate list: top-N suggestions + a few common combos
    recipes = [g["suggest"] for g in guesses[:top]] + [
        "hex|b64[mode=dec,strict=false]",
        "b64[mode=dec,strict=false]|hex",
        "b64[mode=dec,strict=false]|b64[mode=dec,strict=false]",
    ]

    tried = [try_recipe(r, data) for r in recipes]
    tried.sort(key=lambda x: x[2], reverse=True)

    t = Table(title="Autosolve Results")
    t.add_column("Rank", justify="right")
    t.add_column("Recipe")
    t.add_column("Score")
    for i, (r, out, sc) in enumerate(tried[:5], 1):
        t.add_row(str(i), r, f"{sc:.2f}")
    console.print(t)
    console.rule("Best Output")
    sys.stdout.buffer.write(tried[0][1])

def main():
    console.print(f"[magenta]{BANNER}[/magenta]")

    # 🔌 dynamically load every plugin in plugins/
    load_plugins()

    ap = argparse.ArgumentParser(prog="neon", description="AR3S: Neon 4om1ni0n")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List available plugins")

    p_run = sub.add_parser("run", help="Run a recipe (e.g., b64 or b64|b64)")
    p_run.add_argument("-r", "--recipe", required=True)
    p_run.add_argument("-s", "--string")
    p_run.add_argument("-f", "--file")

    # Detect command
    p_detect = sub.add_parser("detect", help="Guess likely transforms")
    p_detect.add_argument("-s", "--string")
    p_detect.add_argument("-f", "--file")

    # Autosolve command
    p_auto = sub.add_parser("autosolve", help="Detect -> try top recipes -> rank outputs")
    p_auto.add_argument("-s", "--string")
    p_auto.add_argument("-f", "--file")
    p_auto.add_argument("-n", "--top", type=int, default=3, help="Try top-N guesses")

    args = ap.parse_args()
    if args.cmd == "list":
        cmd_list()
    elif args.cmd == "run":
        cmd_run(args.recipe, args.string, args.file)
    elif args.cmd == "detect":
        cmd_detect(args.string, args.file)
    elif args.cmd == "autosolve":
        cmd_autosolve(args.string, args.file, args.top)

if __name__ == "__main__":
    main()
