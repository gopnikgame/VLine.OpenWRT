"""Build a standalone, offline demo using the LuCI view and CSS."""
import argparse
from pathlib import Path
import re


REQUIRE = re.compile(r"""^['"]require ([\w.-]+)(?: as ([A-Za-z_]\w*))?['"];$""", re.MULTILINE)


def bundle_view(resources, entry):
    """Inline the view's LuCI class factories and construct each dependency once."""
    instances = {"baseclass": "demoBase", "view": "demoBase"}
    visiting = set()
    statements = []

    def load(name):
        if name in instances:
            return instances[name]
        if name in visiting:
            raise ValueError(f"Circular LuCI dependency at {name}")
        visiting.add(name)
        file = resources.joinpath(*name.split(".")).with_suffix(".js")
        source = file.read_text(encoding="utf-8")
        parameters = []
        arguments = []
        for dependency, alias in REQUIRE.findall(source):
            parameters.append(alias or re.sub(r"[^A-Za-z0-9_]", "_", dependency))
            arguments.append(load(dependency))
        visiting.remove(name)
        variable = f"module{len(statements)}"
        statements.append(
            f"const {variable} = new ((function({', '.join(parameters)}) {{\n"
            f"{source}\n}})({', '.join(arguments)}))();"
        )
        instances[name] = variable
        return variable

    page = load(entry)
    return "\n".join([*statements, f"return {page};"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    here = Path(__file__).resolve().parent
    resources = here.parents[1] / "luci/htdocs/luci-static/resources"
    template = (here / "demo-template.html").read_text(encoding="utf-8")
    styles = (resources / "vpn-routing/preview.css").read_text(encoding="utf-8")
    view = bundle_view(resources, "view.vpn-routing.preview")
    output.write_text(template.replace("@@VPN_ROUTING_STYLE@@", styles).replace("@@VPN_ROUTING_VIEW@@", view), encoding="utf-8")


if __name__ == "__main__":
    main()
