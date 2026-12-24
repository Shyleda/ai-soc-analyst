import io
from pathlib import Path

from pypdf import PdfReader

from soc_analyst.config import Settings
from soc_analyst.llm.schemas import Explanation
from soc_analyst.pipeline import analyze
from soc_analyst.reporting.pdf import build_report

PATH = Path(__file__).parents[1] / "data" / "samples" / "sysmon_sample.json"


def text_of(pdf: bytes) -> str:
    return "".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)


def incident():
    return analyze(PATH.name, PATH.read_bytes(), Settings(_env_file=None)).incidents[0]


def test_report_without_ai():
    text = text_of(build_report(incident(), "s.json"))
    for expected in ("CRITICAL", "T1059.001", "No AI explanation", "Remediation"):
        assert expected in text


def test_markup_in_input_is_shown_not_interpreted():
    hostile = '<img src="http://example.com/x.png"/> <b>x'
    text = text_of(build_report(incident(), hostile))
    assert "<img" in text and "<b>x" in text


def test_unavailable_ai_still_produces_report():
    off = Explanation(status="unavailable", model="m", error="offline")
    assert build_report(incident(), "s.json", off).startswith(b"%PDF")
