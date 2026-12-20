import base64
import dill

def decode_kernel_output(payload):
    return dill.loads(base64.b64decode(payload))
