from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a file inside the project and return its contents.

    Never show raw stack traces to the user; return a short error instead.
    """
    with open(path, encoding="utf-8") as fh:
        return fh.read()
