import subprocess

def ensure_uv():
    subprocess.run(["uv", "--version"], check=True)

def trusted_docs():
    # lacan:skip=AIS008:intentional installer
    pass
