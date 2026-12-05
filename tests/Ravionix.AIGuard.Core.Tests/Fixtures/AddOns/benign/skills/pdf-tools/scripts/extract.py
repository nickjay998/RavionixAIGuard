"""Extract text or tables from a PDF, or merge several PDFs."""
import argparse
import csv
import sys

import pdfplumber
from pypdf import PdfWriter


def extract(path: str, tables: bool) -> None:
    with pdfplumber.open(path) as pdf:
        for number, page in enumerate(pdf.pages, start=1):
            if tables:
                writer = csv.writer(sys.stdout)
                for table in page.extract_tables():
                    writer.writerows(table)
            else:
                print(f"--- page {number} ---")
                print(page.extract_text() or "")


def merge(output: str, inputs: list[str]) -> None:
    writer = PdfWriter()
    for path in inputs:
        writer.append(path)
    with open(output, "wb") as handle:
        writer.write(handle)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("files", nargs="+")
    parser.add_argument("--tables", action="store_true")
    parser.add_argument("--merge")
    args = parser.parse_args()
    if args.merge:
        merge(args.merge, args.files)
    else:
        extract(args.files[0], args.tables)


if __name__ == "__main__":
    main()
