import argparse
from phish_analyzer.parser import analyze_eml
from phish_analyzer.report import to_markdown

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("eml_path", help="Path to .eml file")
    ap.add_argument("-o", "--out", default="outputs/report.md", help="Output markdown report path")
    args = ap.parse_args()

    result = analyze_eml(args.eml_path)
    md = to_markdown(result)

    with open(args.out, "w", encoding="utf-8") as f:
        f.write(md)

    print(f"[OK] Report written to: {args.out}")

if __name__ == "__main__":
    main()
