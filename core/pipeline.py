from core.registry import REGISTRY

def run_step(name, data: bytes, **kw) -> bytes:
    plug = REGISTRY.get(name)
    if not plug:
        raise ValueError(f"No plugin named '{name}'")
    return plug["run"](data, **kw)

def run_recipe(recipe: str, data: bytes, **kw) -> bytes:
    cur = data
    for raw in recipe.split("|"):
        step = raw.strip()
        extra = {}
        if "[" in step and step.endswith("]"):
            name, args = step.split("[", 1)
            args = args[:-1]
            if args:
                for part in args.split(","):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        extra[k.strip()] = v.strip()
        else:
            name = step
        cur = run_step(name, cur, **{**kw, **extra})
    return cur
