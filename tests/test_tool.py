import json
from pathlib import Path

from env_drift_guard.cli import analyze_drift, main
from env_drift_guard.parser import parse_env_file, render_sanitized_example


def test_parse_env_file_handles_quotes_exports_comments_and_duplicates(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# App config\n"
        "export API_URL='https://api.example.com'\n"
        "DB_NAME=\"app_db\" # inline comment\n"
        "COLOR=\"#ff00aa\" # keeps hash inside quotes\n"
        "PORT=8080\n"
        "PORT=9090\n",
        encoding="utf-8",
    )
    parsed = parse_env_file(env_file)
    assert parsed.entries["API_URL"].value == "https://api.example.com"
    assert parsed.entries["DB_NAME"].value == "app_db"
    assert parsed.entries["COLOR"].value == "#ff00aa"
    assert parsed.entries["PORT"].value == "9090"
    assert parsed.duplicates == [("PORT", 6)]


def test_analyze_drift_python_and_js_clean_and_strict_exit_codes(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from os import getenv\n"
        "# os.getenv('COMMENTED_OUT')\n"
        "db = os.environ['DATABASE_URL']\n"
        "token = os.environ.get('API_TOKEN', '')\n"
        "mode = getenv('APP_MODE')\n",
        encoding="utf-8",
    )
    web_dir = tmp_path / "frontend"
    web_dir.mkdir()
    (web_dir / "config.ts").write_text(
        "// process.env.IGNORED_COMMENT\n"
        "export const endpoint = process.env.NEXT_PUBLIC_API;\n"
        "export const flag = import.meta.env.VITE_FEATURE;\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "DATABASE_URL=postgres://localhost/app\n"
        "API_TOKEN=secret\n"
        "APP_MODE=production\n"
        "NEXT_PUBLIC_API=https://api.local\n"
        "VITE_FEATURE=true\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "DATABASE_URL=postgres://localhost/example\n"
        "API_TOKEN=<your-token>\n"
        "APP_MODE=development\n"
        "NEXT_PUBLIC_API=https://api.example.com\n"
        "VITE_FEATURE=false\n",
        encoding="utf-8",
    )

    report = analyze_drift(
        root=tmp_path,
        env_path=tmp_path / ".env",
        example_path=tmp_path / ".env.example",
    )
    assert report.has_issues is False
    assert report.referenced_keys_count == 5
    assert main(["check", "--root", str(tmp_path), "--strict"]) == 0


def test_detects_missing_unused_secret_leak_and_ignores(tmp_path: Path, capsys) -> None:
    (tmp_path / "service.py").write_text(
        "import os\n"
        "key = os.environ['STRIPE_KEY']\n"
        "extra = os.getenv('RUNTIME_ONLY')\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "STRIPE_KEY=sk_test_123\n"
        "DEAD_VAR=1\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "STRIPE_KEY=" + "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv\n"
        "DEAD_VAR=1\n",
        encoding="utf-8",
    )

    rc = main(
        [
            "check",
            "--root",
            str(tmp_path),
            "--ignore",
            "RUNTIME_*",
            "--format",
            "json",
            "--strict",
        ]
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["missing_in_env"] == []
    assert out["unused_in_code"] == ["DEAD_VAR"]
    assert len(out["example_secret_leaks"]) == 1
    assert out["example_secret_leaks"][0]["key"] == "STRIPE_KEY"


def test_sync_example_preserves_comments_and_redacts_secrets(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    example_file = tmp_path / ".env.example"
    env_file.write_text(
        "# Core secrets\n"
        "GEMINI_API_KEY=" + "AIzaSy" + "DummyRealLookingSecretValue12345\n"
        "\n"
        "export PORT=8000\n",
        encoding="utf-8",
    )

    rc = main(["sync-example", "--env", str(env_file), "--output", str(example_file)])
    assert rc == 0
    expected = "# Core secrets\nGEMINI_API_KEY=\n\nPORT=\n"
    assert example_file.read_text(encoding="utf-8") == expected
    assert render_sanitized_example(tmp_path / "missing.env") == ""
