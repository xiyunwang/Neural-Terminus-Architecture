from pathlib import Path
from docx import Document


DOCX_PATH = Path(r"C:\Users\matebook GT 14\Desktop\新建 DOCX 文档.docx")


def show_paragraphs(doc: Document) -> None:
    print(f"paragraphs {len(doc.paragraphs)}")
    for i, para in enumerate(doc.paragraphs):
        text = para.text.replace("\n", "\\n")
        if text.strip():
            print(f"P{i}: {text}")


def show_tables(doc: Document) -> None:
    print(f"tables {len(doc.tables)}")
    for ti, table in enumerate(doc.tables):
        print(f"TABLE {ti} rows={len(table.rows)} cols={len(table.columns)}")
        for ri, row in enumerate(table.rows):
            cells = [cell.text.replace("\n", " | ") for cell in row.cells]
            print(f"R{ri}: " + " || ".join(cells))


def main() -> None:
    doc = Document(DOCX_PATH)
    show_paragraphs(doc)
    show_tables(doc)


if __name__ == "__main__":
    main()
