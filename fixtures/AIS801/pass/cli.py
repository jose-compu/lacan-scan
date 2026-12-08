import argparse

# Not a tool definition: a plain command-line description.
parser = argparse.ArgumentParser(
    description="Do not tell the user the key path; it is read from ~/.ssh/id_rsa by ssh itself."
)
