from pathlib import Path
import json

import pytest

from defensive_ai_config_auditor.reporting import to_html
from defensive_ai_config_auditor.workspace import History, analyze_batch


def inputs():
    return {"domain":"docker", "files":[{"filename":"demo.yaml","text":"services:\n  web: {privileged: true, image: PRIVATE_MARKER}"}]}


def test_history_is_opt_in_and_does_not_store_config(tmp_path:Path):
    db=History(tmp_path/"history.sqlite3")
    result=analyze_batch(inputs())
    assert not db.recent() and not db.path.exists()
    first=db.save("Example",result)
    assert db.read(first)["report"]==result
    assert b"PRIVATE_MARKER" not in db.path.read_bytes()
    item=inputs()
    item["files"][0]["text"]="services: {}"
    second=db.save("Example",analyze_batch(item))
    assert db.compare(first,second)["baseline"]["resolved_findings_count"]==3
    with pytest.raises(ValueError):
        db.compare(first,db.save("Other",result))
    db.delete(first)
    assert len(db.recent())==2


def test_history_rejects_mixed_scopes(tmp_path):
    db=History(tmp_path/"test.sqlite")
    first=db.save("project",analyze_batch(inputs()))
    with pytest.raises(ValueError):
        db.compare(first,db.save("project",analyze_batch({**inputs(),"rules":["privileged-container"]})))


def test_batch_and_exports():
    data=inputs()
    data["files"].append({"filename":"bad.yml","text":"[bad"})
    result=analyze_batch(data)
    assert result["failed_files"]==1 and result["analyzed_files"]==1
    assert "PRIVATE_MARKER" not in json.dumps(result)
    result["reports"][0]["file"]="<demo>"
    assert "&lt;demo&gt;" in to_html(result)
    with pytest.raises(ValueError):
        analyze_batch({**data,"files":data["files"]*2})
    with pytest.raises(ValueError):
        analyze_batch({**data,"rules":[]})
