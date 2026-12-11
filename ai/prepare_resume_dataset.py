"""Extract numeric features from opt-in resumes for human relevance labeling.

The CSV contains application/job IDs for review linkage; treat it as sensitive.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import s3_storage
from ai.resume_features import extract_resume_text
from server import db, decompress_resume, score_profile

FIELDS=["application_id","job_id","required_skill_coverage","relevant_experience_years","minimum_experience_ratio","education_match","relevant"]


def main() -> None:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=Path("ai/review/resume-relevance-labels.csv"))
    args=parser.parse_args()
    with db() as conn:
        rows=conn.execute("""SELECT a.id,a.details_json,a.resume_key,a.resume_blob,a.resume_filename,
            j.id AS job_id,j.skills_json,j.min_years,j.minimum_education
            FROM applications a JOIN jobs j ON j.id=a.job_id
            WHERE (a.resume_key IS NOT NULL OR a.resume_blob IS NOT NULL)
              AND a.model_training_consent=1
            ORDER BY a.id""").fetchall()
    records=[]
    skipped=0
    for row in rows:
        details=json.loads(row["details_json"])
        if not details.get("model_training_consent"):
            skipped+=1
            continue
        if row["resume_key"]:
            payload,_=s3_storage.read_resume(row["resume_key"])
        else:
            payload=decompress_resume(bytes(row["resume_blob"]))
        extension=Path(row["resume_filename"] or "resume.pdf").suffix.lower()
        text=extract_resume_text(payload,extension)
        _,factors=score_profile(details,json.loads(row["skills_json"]),float(row["min_years"]),row["minimum_education"],text)
        records.append({
            "application_id":row["id"],"job_id":row["job_id"],
            "required_skill_coverage":round(factors["skill_alignment"]/100,6),
            "relevant_experience_years":float(factors["experience_years"]),
            "minimum_experience_ratio":round(factors["experience_alignment"]/100,6),
            "education_match":round(factors["education_alignment"]/100,6),
            "relevant":"",
        })
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open("w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(records)
    print(f"Created {args.output} with {len(records)} consented resume feature rows; skipped {skipped} applications without training consent.")
    print("Review each row against the specific role and enter relevant=0 or 1. Keep the CSV private: its application/job IDs can link back to people. Do not add resume text, names, or contact details.")


if __name__=="__main__":
    main()
