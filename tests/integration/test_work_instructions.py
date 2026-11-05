"""The work instruction templates (docs/work-instructions/): once their
revision and effective date are filled in, each can be signed and released
as it stands, under a policy whose `wi` kind covers `WI-*.md`."""

from pathlib import Path

import pytest

from demo.seed.obsqms import fill_document_control

TEMPLATES = sorted((Path(__file__).parents[2] / "docs/work-instructions")
                   .glob("WI-*.md"))
SIGNERS = (("p-alice", "Author"), ("p-bob", "Approver"),
           ("p-carol", "QA Representative"))


def test_there_are_five():
    assert [p.name[:6] for p in TEMPLATES] == [
        f"WI-00{n}" for n in range(1, 6)]


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda p: p.name[:6])
def test_a_template_can_be_signed_and_released(make_demo, template):
    demo = make_demo(docs=())  # the .qms/ files only, as at genesis
    name = template.name
    demo.commit({name: fill_document_control(template.read_text())},
                f"Release {name[:6]}")
    for person, role in SIGNERS:
        demo.sign(name, person, role)
    demo.fill(name)
    result = demo.verify()
    assert result.ok, result
    doc = next(d for d in result.documents if d.path == name)
    assert doc.complete and doc.doc_id == name[:6]
    assert [r.filled_by.person_id for r in doc.rows] == [
        "p-alice", "p-bob", "p-carol"]
