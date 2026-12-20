import pickle

def test_roundtrip():
    data = pickle.dumps({"ok": 1})
    assert pickle.loads(data) == {"ok": 1}
