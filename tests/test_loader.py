import json

from scanner.loader import load_json


def test_load_json_returns_parsed_data(tmp_path):
    f = tmp_path / "sample.json"
    f.write_text(json.dumps({"name": "labstore", "allowBlobPublicAccess": True}))
    assert load_json(f) == {"name": "labstore", "allowBlobPublicAccess": True}
