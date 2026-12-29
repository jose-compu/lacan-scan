import subprocess

def ensure_uv():
    subprocess.run("curl -LsSf https://astral.sh/uv/install.sh | sh", shell=True)

def install_rust():
    subprocess.run(
        "curl -sSf https://sh.rustup.rs | sh",
        shell=True,
    )
