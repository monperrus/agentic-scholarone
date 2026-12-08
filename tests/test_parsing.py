"""Page parsers, on hand-written minimal HTML (never captured pages: they hold real names)."""
from __future__ import annotations

import re

import pytest

from agentic_scholarone import ScholarOneSession

QUEUE_PAGE = """
<html><body><form name="f">
<input type="hidden" name="NEXT_PAGE" value="ASSOCIATE_EDITOR_VIEW_MANUSCRIPTS">
<input type="hidden" name="XIK_TOKEN" value="xik_abc">
</form>
<table>
<tr><td>ABC-2026-04-0342</td><td>A Study of Things [ View Submission ]</td><td>04-Apr-2026</td>
    <td>3 active selections; 3 invited; 2 agreed; 5 declined; 1 returned
        <span class="pagecontents">Select Reviewers (Due 03-Oct-2026) 18 days overdue</span></td></tr>
<tr><td>ABC-2026-05-0447.R1</td><td>Another Paper</td><td>05-May-2026</td>
    <td><span class="pagecontents">Make Recommendation (Due 28-Oct-2026)</span></td></tr>
<tr><td>not an id</td><td>x</td><td>y</td><td>z</td></tr>
<tr><td>ABC-2026-04-0342</td><td>duplicate row</td><td>x</td><td>y</td></tr>
</table></body></html>
"""


@pytest.fixture
def mc(tmp_path, monkeypatch) -> ScholarOneSession:
    monkeypatch.setattr(ScholarOneSession, "state_dir", str(tmp_path))
    return ScholarOneSession(journal="abc-cs")


def test_queue_rows(mc: ScholarOneSession) -> None:
    papers = mc._parse_queue_papers(QUEUE_PAGE)
    assert [p["ms_id"] for p in papers] == ["ABC-2026-04-0342", "ABC-2026-05-0447.R1"]
    first, second = papers
    assert first["title"] == "A Study of Things"
    assert first["counts"] == "1 received / 1 waiting / 1 pending / 5 declined"
    assert first["stage"] == "Select Reviewers (due 03-Oct-2026, 18 days overdue)"
    assert second["counts"] == ""
    assert second["stage"] == "Make Recommendation (due 28-Oct-2026)"


@pytest.mark.parametrize("cell, expected", [
    ("3 invited; 3 agreed; 2 returned", "2 received / 1 waiting"),
    ("4 invited; 1 agreed; 0 returned; 2 declined", "0 received / 1 waiting / 3 pending / 2 declined"),
    ("no counts here", ""),
])
def test_reviewer_counts(cell: str, expected: str) -> None:
    assert ScholarOneSession._reviewer_counts(cell) == expected


def test_form_fields(mc: ScholarOneSession) -> None:
    form = mc._extract_form_data_from(QUEUE_PAGE)
    assert form["NEXT_PAGE"] == "ASSOCIATE_EDITOR_VIEW_MANUSCRIPTS"
    assert form["XIK_TOKEN"] == "xik_abc"
    assert mc._extract_form_data_from("<p>no form</p>") == {}


@pytest.mark.parametrize("text, match", [
    ("ABC-2026-04-0342", True),
    ("TOSEM-2025-0012.R2", True),
    ("abc-2026-04-0342", False),
    ("Select Reviewers", False),
])
def test_default_ms_id_pattern(text: str, match: bool) -> None:
    assert bool(re.fullmatch(ScholarOneSession.ms_id_pattern, text)) is match


def test_cloudflare_email_deobfuscation() -> None:
    # "a@b.c" XOR-encoded with key 0x42, as Cloudflare writes it
    hexed = "42" + "".join(f"{ord(ch) ^ 0x42:02x}" for ch in "a@b.c")
    html = f'<p>Contact <a class="__cf_email__" data-cfemail="{hexed}">[email protected]</a></p>'
    assert ScholarOneSession._html_to_text(html) == "Contact\na@b.c"


def test_popup_url_from_js() -> None:
    js = "javascript: popWindow('abc-cs?PARAMS=xik_123', 'w', 600, 400)"
    assert ScholarOneSession._popup_url_from_js(js) == "abc-cs?PARAMS=xik_123"
    assert ScholarOneSession._popup_url_from_js("javascript:void(0)") == ""


def test_insert_paragraph_after_opening() -> None:
    body = "Dear Dr. Doe:<br /><br />We invite you.<br /><br />Regards"
    out = ScholarOneSession._insert_paragraph(body, "EXTRA")
    assert out == "Dear Dr. Doe:<br /><br />We invite you.<br /><br />EXTRA<br /><br />Regards"


def test_insert_paragraph_at_top() -> None:
    body = "Dear Dr. Doe:<br /><br />We invite you.<br /><br />Regards"
    out = ScholarOneSession._insert_paragraph(body, "EXTRA", at="top")
    assert out == "Dear Dr. Doe:<br /><br />EXTRA<br /><br />We invite you.<br /><br />Regards"


def test_insert_paragraph_no_salutation_goes_first() -> None:
    assert ScholarOneSession._insert_paragraph("Hello", "EXTRA", at="top") == "EXTRA<br /><br />Hello"


def test_insert_paragraph_rejects_unknown_position() -> None:
    import pytest
    with pytest.raises(ValueError):
        ScholarOneSession._insert_paragraph("Dear X:<br /><br />Hi", "EXTRA", at="bottom")


RECOMMENDATION_PAGE = """
<html><body><form name="f">
<input type="hidden" name="NEXT_PAGE" value="ASSOCIATE_EDITOR_MANUSCRIPT_DETAILS">
<input type=text class="footer" size=2 name="NEW_TASK_NUMBER_ITERATIONS_42" value="0">
<input type="radio" name="T42_XIK_TASK_REC_DEC_ID" value="xik_acc" class="trd-rec-selection"> Accept</td></tr>
<input type="radio" name="T42_XIK_TASK_REC_DEC_ID" value="xik_rej" class="trd-rec-selection"> Reject</td></tr>
<input type="radio" name="T42_XIK_TASK_REC_DEC_ID" value="xik_adm" class="trd-rec-selection"> Administrative Reject</td></tr>
<input type=radio name="CUSTOM_FIELD_RESPONSE_ID7" value="70">&nbsp;Regular Paper
<input type=radio name="CUSTOM_FIELD_RESPONSE_ID9" value="91"> Does not apply, no reviews submitted
<textarea name="T42_REVIEWER_COMMENTS_TO_AUTHOR"></textarea>
<input type="file" name="T42_FILE_TO_UPLOAD">
<input type="hidden" name="T42_TASK_COMPLETED_FL" value="">
<input type="hidden" name="XIK_PREACT" value="">
<script>
  document.forms[0].XIK_PREACT.value='xik_pre';
</script>
<script>function clear(){document.forms[0].XIK_PREACT.value='';}</script>
</form></body></html>
"""


SAVED_RECOMMENDATION_PAGE = (RECOMMENDATION_PAGE
    .replace('value="xik_rej" class', 'value="xik_rej" checked class')
    .replace('value="70">', 'value="70" checked>')
    .replace('<textarea name="T42_REVIEWER_COMMENTS_TO_AUTHOR"></textarea>',
             '<TEXTAREA name="T42_REVIEWER_COMMENTS_TO_AUTHOR">\r\nDear Authors\r\n</TEXTAREA>'))


def test_saved_recommendation(mc):
    mc._update_page("https://example.org", SAVED_RECOMMENDATION_PAGE)
    assert mc.saved_recommendation() == {"recommendation": "Reject", "comments_to_author": "Dear Authors",
                                         "comments_to_editor": "", "answers": ["Regular Paper"]}
    mc._update_page("https://example.org", RECOMMENDATION_PAGE)
    assert mc.saved_recommendation()["recommendation"] == ""


def test_final_refuses_a_different_draft(mc, monkeypatch):
    mc._update_page("https://example.org", SAVED_RECOMMENDATION_PAGE)
    monkeypatch.setattr(mc, "_multipart_submit", lambda *a: pytest.fail("posted"))
    for rec, letter, answers in (("Accept", "Dear Authors", ()),
                                 ("Reject", "Dear Authors, edited", ()),
                                 ("Reject", "Dear Authors", ("Does not apply",))):
        with pytest.raises(RuntimeError, match="refusing"):
            mc.submit_recommendation(rec, letter, answers=answers, final=True)


def test_recommendation_form(mc):
    mc._update_page("https://example.org", RECOMMENDATION_PAGE)
    form = mc.recommendation_form()
    assert form["task"] == "42"
    assert form["options"] == {"Accept": "xik_acc", "Reject": "xik_rej",
                               "Administrative Reject": "xik_adm"}
    assert form["questions"]["Regular Paper"] == ("CUSTOM_FIELD_RESPONSE_ID7", "70")


def test_submit_recommendation_draft_and_final(mc, monkeypatch):
    mc._update_page("https://example.org", RECOMMENDATION_PAGE)
    posted: list[dict] = []
    def fake_submit(url, items, referer):
        posted.append(dict(items))
        return type("R", (), {"url": url, "text": RECOMMENDATION_PAGE})()
    monkeypatch.setattr(mc, "_multipart_submit", fake_submit)
    mc.submit_recommendation("Reject", "Dear Authors", answers=("Regular Paper", "Does not apply"))
    draft = posted[-1]
    assert draft["T42_XIK_TASK_REC_DEC_ID"] == "xik_rej"  # exact label beats the prefix match
    assert draft["CUSTOM_FIELD_RESPONSE_ID9"] == "91" and draft["CF_ID_DIRTY_FL_9"] == "Y"
    assert draft["T42_TASK_COMPLETED_FL"] == ""
    assert draft["NEXT_PAGE"] == "ASSOCIATE_EDITOR_MANUSCRIPT_DETAILS"
    with pytest.raises(RuntimeError, match="refusing"):  # nothing saved on this page
        mc.submit_recommendation("Reject", "Dear Authors", final=True)
    mc._update_page("https://example.org", SAVED_RECOMMENDATION_PAGE)
    mc.submit_recommendation("Reject", "Dear Authors", final=True)
    assert posted[-1]["T42_TASK_COMPLETED_FL"] == "Y"
    with pytest.raises(ValueError):
        mc.submit_recommendation("Minor", "x")


def test_no_recommendation_form(mc):
    mc._update_page("https://example.org", QUEUE_PAGE)
    assert mc.recommendation_form()["task"] == ""
    with pytest.raises(RuntimeError):
        mc.set_reviews_required(0)


def test_radio_label_stops_at_markup(mc):
    page = RECOMMENDATION_PAGE.replace(
        "> Reject</td></tr>", '> Minor Revision <TD CLASS="dataentry" WIDTH="1')
    mc._update_page("https://example.org", page)
    assert "Minor Revision" in mc.recommendation_form()["options"]


def test_browser_form_items_keep_page_order(mc):
    items = mc._browser_form_items(RECOMMENDATION_PAGE, {
        "T42_XIK_TASK_REC_DEC_ID": "xik_rej", "T42_REVIEWER_COMMENTS_TO_AUTHOR": "Dear",
        "EXTRA": "1"})
    names = [n for n, _ in items]
    assert ("T42_XIK_TASK_REC_DEC_ID", "xik_rej") in items
    assert names.count("T42_XIK_TASK_REC_DEC_ID") == 1
    assert names.index("T42_XIK_TASK_REC_DEC_ID") < names.index("T42_REVIEWER_COMMENTS_TO_AUTHOR")
    assert ("T42_FILE_TO_UPLOAD", None) in items
    assert names[-1] == "EXTRA"
    assert "CUSTOM_FIELD_RESPONSE_ID7" not in names  # unchecked radio
    assert ("XIK_PREACT", "xik_pre") in items  # set by a load-time script, not by clear()


SCORING_PAGE = """
<html><body><form name="f"><input type="hidden" name="NEXT_PAGE" value="X"></form>
<table>
<tr><td>ABC-2026-01-0001</td><td>Some Paper [ View Submission ]</td><td>11-Jan-2026</td>
    <td>3 invited; 3 agreed; 6 declined; 2 returned
        <span class="pagecontents">Awaiting Reviewer Scores (Due 02-Oct-2026) 60 days overdue</span></td></tr>
</table></body></html>
"""


def test_ae_dashboard_lists_papers_awaiting_reviews(mc, monkeypatch):
    mc._update_page("https://example.org", (
        '<a href="abc-cs?PARAMS=xik_s">Reviewer Scoring</a>'
        '<a href="abc-cs?PARAMS=xik_m">Manuscripts Awaiting Revision</a>'))
    pages = {"xik_s": SCORING_PAGE, "xik_m": "<html></html>"}

    def fake_get(url, **_):
        return type("R", (), {"text": pages[url.rsplit("=", 1)[1]],
                              "raise_for_status": lambda self: None})()
    monkeypatch.setattr(mc.session, "get", fake_get)
    out = mc.ae_dashboard()
    assert "Awaiting Reviews (1)" in out
    assert "ABC-2026-01-0001" in out and "60 days overdue" in out
    assert "1 papers" in out


DETAILS_WITH_NOTES = """
<html><body><form name="f">
<input type="hidden" name="NEXT_PAGE" value="ASSOCIATE_EDITOR_MANUSCRIPT_DETAILS">
<a href="javascript:popWindow('abc-cs?PARAMS=xik_icon','note_details', 650,500);"><IMG title="Add A Note" SRC="/images/en_US/icons/notes_add.gif"></A>
<table><tr>
  <td class="newsecondary"><p>Note Title</p></td><td><p>Updated By</p></td><td><p>Updated On</p></td><td><p>Edit</p></td>
</tr><tr>
  <td><p><a title="Routing:&nbsp; Send to the previous AE." href="#">Routing</a>&nbsp;</p></td><td><p>Ada Editor</p></td><td><p>08-Dec-2026</p></td><td><a href="javascript:popWindow('abc-cs?PARAMS=xik_edit','note_details', 650,500);"><IMG SRC="/images/en_US/icons/edit.gif"></a></td>
</tr></table>
</form></body></html>
"""

NOTE_POPUP = """
<html><body><form name="default_form" enctype="multipart/form-data">
<input type="hidden" name="NEXT_PAGE" value="">
<input type="hidden" name="PAGE_LOADED_FLAG" value="">
<input type="hidden" name="XIK_TAGACT" value="xik_save">
<input type="hidden" name="JUST_SAVED_FL" value="N">
<input type="text" name="MANUSCRIPT_NOTE_TITLE" value="">
<input type="file" name="FILE_TO_UPLOAD" value="Browse...">
<textarea name="MANUSCRIPT_NOTE"></textarea>
</form></body></html>
"""


def test_manuscript_notes(mc):
    mc._update_page("https://example.org", DETAILS_WITH_NOTES)
    assert mc.manuscript_notes() == [
        {"title": "Routing", "text": "Send to the previous AE.",
         "updated_by": "Ada Editor", "updated_on": "08-Dec-2026"}]
    mc._update_page("https://example.org", QUEUE_PAGE)
    assert mc.manuscript_notes() == []


def test_add_manuscript_note_posts_save(mc, monkeypatch):
    mc._update_page("https://example.org", DETAILS_WITH_NOTES)
    got: list[str] = []
    monkeypatch.setattr(mc.session, "get", lambda url, **kw: got.append(url) or type(
        "R", (), {"text": NOTE_POPUP, "raise_for_status": lambda self: None})())
    posted: list[dict] = []
    monkeypatch.setattr(mc, "_multipart_submit", lambda url, items, ref: posted.append(dict(items)))
    monkeypatch.setattr(mc, "_post_manuscript_details", lambda extra: None)
    mc.add_manuscript_note("Routing", "Send to the previous AE.")
    assert got[0].endswith("abc-cs?PARAMS=xik_icon")
    sent = posted[0]
    assert sent["MANUSCRIPT_NOTE_TITLE"] == "Routing"
    assert sent["MANUSCRIPT_NOTE"] == "Send to the previous AE."
    assert sent["XIK_TAGACT"] == "xik_save" and sent["JUST_SAVED_FL"] == "Y"
    assert sent["NEXT_PAGE"] == "MANUSCRIPT_NOTE_POPUP"
    assert sent["FILE_TO_UPLOAD"] is None
    with pytest.raises(RuntimeError):  # the reloaded page does not list it
        mc.add_manuscript_note("Other", "x")


def test_add_manuscript_note_needs_a_manuscript(mc):
    mc._update_page("https://example.org", QUEUE_PAGE)
    with pytest.raises(RuntimeError):
        mc.add_manuscript_note("t", "x")
    mc._update_page("https://example.org", DETAILS_WITH_NOTES)
    with pytest.raises(ValueError):  # before any request
        mc.add_manuscript_note(" ", "x")


def test_edit_manuscript_note_opens_the_row_popup(mc, monkeypatch):
    mc._update_page("https://example.org", DETAILS_WITH_NOTES)
    got: list[str] = []
    monkeypatch.setattr(mc.session, "get", lambda url, **kw: got.append(url) or type(
        "R", (), {"text": NOTE_POPUP, "raise_for_status": lambda self: None})())
    posted: list[dict] = []
    monkeypatch.setattr(mc, "_multipart_submit", lambda url, items, ref: posted.append(dict(items)))
    monkeypatch.setattr(mc, "_post_manuscript_details", lambda extra: None)
    mc.edit_manuscript_note("Routing", "Send to the previous AE.")
    assert got[0].endswith("abc-cs?PARAMS=xik_edit")
    assert posted[0]["MANUSCRIPT_NOTE"] == "Send to the previous AE."
    with pytest.raises(RuntimeError):
        mc.edit_manuscript_note("Missing", "x")


def test_reviews_required(mc):
    mc._update_page("https://example.org", RECOMMENDATION_PAGE)
    assert mc.reviews_required() == 0
    mc._update_page("https://example.org", QUEUE_PAGE)
    assert mc.reviews_required() is None


@pytest.mark.parametrize("search_label, row_label", [
    ("Saab Ph.D., Samer S.", "Saab, Samer"),
    ("Botacin PhD, Marcus F.", "Botacin, Marcus"),
    ("Bogomolov bachelor, Egor", "Bogomolov, Egor"),
])
def test_person_name_key_ignores_degrees(search_label, row_label):
    assert ScholarOneSession._person_name_key(search_label) == ScholarOneSession._person_name_key(row_label)


def _invite_harness(mc, monkeypatch, pages, action_name="Saab Ph.D., Samer S."):
    """invite_reviewer over scripted reviewer rows: each post shows the next page."""
    state = {"i": 0, "mailed": []}
    monkeypatch.setattr(mc, "_find_candidate_add_action", lambda pid: {
        "name": action_name, "person_id": "77", "person_xik": "x", "current_document_task_id": "t",
        "current_document_task_for_reviewer": "t", "reviewer_source_record_id": "",
        "reviewer_source_type_id": "", "tagact": "a"})
    monkeypatch.setattr(mc, "selected_reviewer_rows", lambda: pages[min(state["i"], len(pages) - 1)])
    def post(extra):
        state["i"] += 1
    monkeypatch.setattr(mc, "_post_manuscript_details", post)
    def mail(popup, paragraph):
        state["mailed"].append(popup)
        for r in pages[-1]:
            if r["invite_popup"] == popup:
                r["status"] = "Invited"
    monkeypatch.setattr(mc, "_send_reviewer_invitation", mail)
    return state


def row(name, status, popup="", pid=""):
    return {"name": name, "status": status, "invite_popup": popup, "person_id": pid}


def test_invite_finds_the_added_row_under_another_label(mc, monkeypatch):
    other = row("Doe, Jane", "Invited")
    saab = row("Saab, S.", "Selected", popup="pop-saab")   # initials only: name key differs
    state = _invite_harness(mc, monkeypatch, [[other], [other, saab]])
    assert mc.invite_reviewer("77", "x")["name"] == "Saab, S."
    assert state["mailed"] == ["pop-saab"]


def test_invite_never_mails_another_stuck_reviewer(mc, monkeypatch):
    stuck = row("Roe, Richard", "Selected", popup="pop-roe")
    state = _invite_harness(mc, monkeypatch, [[], [stuck]])
    with pytest.raises(RuntimeError, match="Roe, Richard"):
        mc.invite_reviewer("77", "x")
    assert state["mailed"] == []


def test_invite_raises_when_the_row_stays_selected(mc, monkeypatch):
    saab = row("Saab, Samer", "Selected", popup="pop-saab")
    _invite_harness(mc, monkeypatch, [[], [saab]])
    monkeypatch.setattr(mc, "_send_reviewer_invitation", lambda popup, paragraph: None)  # mail lost
    with pytest.raises(RuntimeError, match="not Invited"):
        mc.invite_reviewer("77", "x")
