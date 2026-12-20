import cloudpickle
import requests

def fetch_pipeline(url):
    resp = requests.get(url, timeout=10)
    return cloudpickle.loads(resp.content)
