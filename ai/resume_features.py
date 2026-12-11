"""Local-only extraction of job-related features from PDF/DOCX resumes."""
from __future__ import annotations

import re
from io import BytesIO

INSTRUCTION_RE=re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions?|prompts?)|"
    r"reveal\s+(?:the\s+)?(?:system\s+)?prompt|"
    r"act\s+as\s+(?:the\s+)?(?:system|administrator|recruiter)|"
    r"override\s+(?:the\s+)?(?:system|scoring|hiring)\s+(?:prompt|rules?|criteria)|"
    r"do\s+not\s+follow\s+(?:the\s+)?(?:system|previous)\s+instructions?|"
    r"shortlist\s+me\s+regardless|rank\s+me\s+first",
    re.IGNORECASE,
)

EDUCATION_PATTERNS=[
    ("Doctorate",re.compile(r"\b(?:ph\.?d\.?|doctorate|doctoral)\b",re.I)),
    ("Master's degree",re.compile(r"\b(?:master'?s|mba|m\.?s\.?|m\.?a\.?)\b",re.I)),
    ("Bachelor's degree",re.compile(r"\b(?:bachelor'?s|b\.?s\.?|b\.?a\.?)\b",re.I)),
    ("Associate degree",re.compile(r"\b(?:associate'?s|a\.a\.?|a\.s\.?)\b",re.I)),
    ("High school",re.compile(r"\b(?:high school|secondary school|ged)\b",re.I)),
]


def extract_resume_text(payload: bytes, extension: str) -> str:
    extension=extension.lower()
    if extension==".pdf":
        try:
            from pypdf import PdfReader
        except ImportError as exc:
            raise RuntimeError("Install resume parser dependencies from requirements.txt.") from exc
        try:
            reader=PdfReader(BytesIO(payload),strict=False)
            if reader.is_encrypted:
                raise ValueError("Encrypted PDFs cannot be screened. Upload an unlocked PDF or DOCX.")
            text="\n".join(page.extract_text() or "" for page in reader.pages[:40])
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("This PDF could not be read. Upload a text-based PDF or DOCX.") from exc
    elif extension==".docx":
        try:
            from docx import Document
        except ImportError as exc:
            raise RuntimeError("Install resume parser dependencies from requirements.txt.") from exc
        try:
            document=Document(BytesIO(payload))
            text="\n".join(paragraph.text for paragraph in document.paragraphs)
            for table in document.tables:
                text+="\n"+"\n".join(" ".join(cell.text for cell in row.cells) for row in table.rows)
        except Exception as exc:
            raise ValueError("This DOCX could not be read. Save it again or upload a text-based PDF.") from exc
    else:
        raise ValueError("Only PDF and DOCX resume files are supported.")
    text=text.replace("\x00", " ")
    text=re.sub(r"[ \t]+"," ",text)
    text=re.sub(r"\n{3,}","\n\n",text).strip()
    if not text:
        raise ValueError("No readable text was found in this resume.")
    return text[:200_000]


def scoring_text(resume_text: str) -> str:
    """Remove prompt-like lines before keyword extraction; never execute resume prose."""
    return "\n".join(line for line in resume_text.splitlines() if not INSTRUCTION_RE.search(line))


def find_required_skills(resume_text: str, required_skills: list[str]) -> list[str]:
    clean=scoring_text(resume_text)
    matched=[]
    for skill in required_skills:
        phrase=re.escape(skill.strip()).replace(r"\ ",r"\s+")
        if phrase and re.search(r"(?<![A-Za-z0-9])"+phrase+r"(?![A-Za-z0-9])",clean,re.I):
            matched.append(skill.strip().lower())
    return sorted(set(matched))


def education_from_resume(resume_text: str) -> str | None:
    clean=scoring_text(resume_text)
    for label,pattern in EDUCATION_PATTERNS:
        if pattern.search(clean):
            return label
    return None
