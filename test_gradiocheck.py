#!/usr/bin/env python3
"""Tests for gradiocheck."""

import json
import os
import tempfile
import unittest

import gradiocheck


class TestFrameworkDetection(unittest.TestCase):
    """Test framework detection."""

    def test_detect_gradio_import(self):
        content = "import gradio as gr\n"
        is_gradio, is_streamlit = gradiocheck.detect_framework(content)
        self.assertTrue(is_gradio)
        self.assertFalse(is_streamlit)

    def test_detect_streamlit_import(self):
        content = "import streamlit as st\n"
        is_gradio, is_streamlit = gradiocheck.detect_framework(content)
        self.assertFalse(is_gradio)
        self.assertTrue(is_streamlit)

    def test_detect_both(self):
        content = "import gradio as gr\nimport streamlit as st\n"
        is_gradio, is_streamlit = gradiocheck.detect_framework(content)
        self.assertTrue(is_gradio)
        self.assertTrue(is_streamlit)

    def test_detect_from_patterns(self):
        content = "demo = gr.Interface(fn=greet, inputs='text', outputs='text')\n"
        is_gradio, is_streamlit = gradiocheck.detect_framework(content)
        self.assertTrue(is_gradio)


class TestGC01ShareAuth(unittest.TestCase):
    """GC01: share=True exposure."""

    def test_share_without_auth(self):
        content = """
import gradio as gr

def greet(name):
    return f"Hello {name}"

demo = gr.Interface(fn=greet, inputs="text", outputs="text")
demo.launch(share=True)
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc01 = [f for f in result.findings if f.rule == "GC01"]
        self.assertTrue(any("without authentication" in f.message for f in gc01))
        self.assertTrue(any(f.severity == "critical" for f in gc01))

    def test_share_with_auth(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch(share=True, auth=("user", "pass"))
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc01 = [f for f in result.findings if f.rule == "GC01"]
        # Should still flag share=True but not as critical
        critical = [f for f in gc01 if f.severity == "critical"]
        self.assertEqual(len(critical), 0)

    def test_no_share(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch()
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc01 = [f for f in result.findings if f.rule == "GC01"]
        self.assertEqual(len(gc01), 0)


class TestGC02ShowError(unittest.TestCase):
    """GC02: show_error exposure."""

    def test_show_error_true(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch(show_error=True)
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc02 = [f for f in result.findings if f.rule == "GC02"]
        self.assertTrue(len(gc02) > 0)

    def test_show_error_false(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch(show_error=False)
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc02 = [f for f in result.findings if f.rule == "GC02"]
        self.assertEqual(len(gc02), 0)


class TestGC03AllowedPaths(unittest.TestCase):
    """GC03: Overly permissive allowed_paths."""

    def test_root_allowed(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch(allowed_paths=["/"])
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc03 = [f for f in result.findings if f.rule == "GC03"]
        self.assertTrue(any("/" in f.message for f in gc03))

    def test_specific_path_ok(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch(allowed_paths=["./data"])
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc03 = [f for f in result.findings if f.rule == "GC03"]
        self.assertEqual(len(gc03), 0)


class TestGC04ServerName(unittest.TestCase):
    """GC04: Server binding to all interfaces."""

    def test_bind_all_interfaces(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch(server_name="0.0.0.0")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc04 = [f for f in result.findings if f.rule == "GC04"]
        self.assertTrue(len(gc04) > 0)

    def test_localhost_ok(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
demo.launch(server_name="127.0.0.1")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc04 = [f for f in result.findings if f.rule == "GC04"]
        self.assertEqual(len(gc04), 0)


class TestGC05FileComponents(unittest.TestCase):
    """GC05: File component security."""

    def test_file_explorer_wide_glob(self):
        content = """
import gradio as gr

with gr.Blocks() as demo:
    explorer = gr.FileExplorer(glob="**/*", root_dir=".")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc05 = [f for f in result.findings if f.rule == "GC05"]
        self.assertTrue(any("glob" in f.message.lower() for f in gc05))

    def test_file_explorer_root_dir(self):
        content = """
import gradio as gr

with gr.Blocks() as demo:
    explorer = gr.FileExplorer(root_dir="/")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc05 = [f for f in result.findings if f.rule == "GC05"]
        self.assertTrue(any("root_dir" in f.message for f in gc05))


class TestGC06LiveMode(unittest.TestCase):
    """GC06: live=True warning."""

    def test_live_true(self):
        content = """
import gradio as gr

demo = gr.Interface(fn=lambda x: x, inputs="text", outputs="text", live=True)
"""
        result = gradiocheck.audit_file("app.py", content=content)
        gc06 = [f for f in result.findings if f.rule == "GC06"]
        self.assertTrue(len(gc06) > 0)


class TestStreamlitChecks(unittest.TestCase):
    """Streamlit-specific checks."""

    def test_cache_mutation(self):
        content = """
import streamlit as st

@st.cache(allow_output_mutation=True)
def get_data():
    return []
"""
        result = gradiocheck.audit_file("app.py", content=content)
        sc03 = [f for f in result.findings if f.rule == "SC03"]
        self.assertTrue(any("mutation" in f.message.lower() for f in sc03))

    def test_file_uploader_no_type(self):
        content = """
import streamlit as st

uploaded = st.file_uploader("Upload a file")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        sc04 = [f for f in result.findings if f.rule == "SC04"]
        self.assertTrue(len(sc04) > 0)

    def test_file_uploader_with_type(self):
        content = """
import streamlit as st

uploaded = st.file_uploader("Upload a file", type=["csv", "txt"])
"""
        result = gradiocheck.audit_file("app.py", content=content)
        sc04 = [f for f in result.findings if f.rule == "SC04"]
        self.assertEqual(len(sc04), 0)

    def test_experimental_api(self):
        content = """
import streamlit as st

st.experimental_rerun()
"""
        result = gradiocheck.audit_file("app.py", content=content)
        sc02 = [f for f in result.findings if f.rule == "SC02"]
        self.assertTrue(len(sc02) > 0)


class TestCommonSecurityChecks(unittest.TestCase):
    """CC: Common security checks."""

    def test_eval_call(self):
        content = """
import gradio as gr

def process(code):
    return eval(code)

demo = gr.Interface(fn=process, inputs="text", outputs="text")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        cc01 = [f for f in result.findings if f.rule == "CC01"]
        self.assertTrue(any("eval" in f.message for f in cc01))
        self.assertTrue(any(f.severity == "critical" for f in cc01))

    def test_subprocess_shell(self):
        content = """
import gradio as gr
import subprocess

def run_cmd(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True).stdout

demo = gr.Interface(fn=run_cmd, inputs="text", outputs="text")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        cc01 = [f for f in result.findings if f.rule == "CC01"]
        self.assertTrue(any("subprocess" in f.message for f in cc01))

    def test_pickle_load(self):
        content = """
import gradio as gr
import pickle

def load_model(data):
    return pickle.loads(data)

demo = gr.Interface(fn=load_model, inputs="file", outputs="text")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        cc01 = [f for f in result.findings if f.rule == "CC01"]
        self.assertTrue(any("pickle" in f.message for f in cc01))

    def test_hardcoded_secret(self):
        content = """
import gradio as gr

API_KEY = "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrs"

def query_api(prompt):
    pass

demo = gr.Interface(fn=query_api, inputs="text", outputs="text")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        cc03 = [f for f in result.findings if f.rule == "CC03"]
        self.assertTrue(any("OpenAI" in f.message for f in cc03))

    def test_path_with_variable(self):
        content = """
import gradio as gr
import os

def read_file(filename):
    path = os.path.join("/data", filename)
    return open(path).read()

demo = gr.Interface(fn=read_file, inputs="text", outputs="text")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        cc02 = [f for f in result.findings if f.rule == "CC02"]
        self.assertTrue(len(cc02) > 0)


class TestMaliciousApp(unittest.TestCase):
    """Test comprehensive malicious app detection."""

    def test_fully_vulnerable(self):
        content = """
import gradio as gr
import subprocess
import pickle

API_KEY = "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrs"

def dangerous_fn(user_input):
    result = eval(user_input)
    subprocess.run(user_input, shell=True)
    return result

demo = gr.Interface(fn=dangerous_fn, inputs="text", outputs="text", live=True)
demo.launch(share=True, show_error=True, server_name="0.0.0.0", allowed_paths=["/"])
"""
        result = gradiocheck.audit_file("app.py", content=content)

        # Should have many issues
        self.assertLess(result.score, 60)
        self.assertEqual(result.grade, "F")

        # Check specific rules found
        rules = {f.rule for f in result.findings}
        self.assertIn("GC01", rules)  # share without auth
        self.assertIn("GC02", rules)  # show_error
        self.assertIn("GC03", rules)  # allowed_paths
        self.assertIn("GC04", rules)  # 0.0.0.0
        self.assertIn("CC01", rules)  # eval/subprocess
        self.assertIn("CC03", rules)  # hardcoded secret


class TestSafeApp(unittest.TestCase):
    """Test safe app passes checks."""

    def test_safe_gradio_app(self):
        content = """
import gradio as gr

def greet(name: str) -> str:
    return f"Hello {name}!"

demo = gr.Interface(
    fn=greet,
    inputs=gr.Textbox(label="Name"),
    outputs=gr.Textbox(label="Greeting"),
    title="Greeting App"
)

if __name__ == "__main__":
    demo.launch()
"""
        result = gradiocheck.audit_file("app.py", content=content)
        critical_high = [f for f in result.findings if f.severity in ("critical", "high")]
        self.assertEqual(len(critical_high), 0)
        self.assertGreaterEqual(result.score, 90)

    def test_safe_streamlit_app(self):
        content = """
import streamlit as st

st.title("My App")
st.write("Hello, world!")

name = st.text_input("Enter your name")
if name:
    st.write(f"Hello, {name}!")
"""
        result = gradiocheck.audit_file("app.py", content=content)
        critical_high = [f for f in result.findings if f.severity in ("critical", "high")]
        self.assertEqual(len(critical_high), 0)
        self.assertGreaterEqual(result.score, 90)


class TestOutputFormatting(unittest.TestCase):
    """Test output formatting."""

    def test_json_output(self):
        content = "import gradio as gr\ndemo = gr.Interface(fn=lambda x:x, inputs='text', outputs='text')\n"
        result = gradiocheck.audit_file("app.py", content=content)
        output = result.to_dict()
        self.assertIn("score", output)
        self.assertIn("grade", output)
        self.assertIn("metadata", output)

    def test_text_output(self):
        content = "import gradio as gr\ndemo = gr.Interface(fn=lambda x:x, inputs='text', outputs='text')\ndemo.launch(share=True)\n"
        result = gradiocheck.audit_file("app.py", content=content)
        text = gradiocheck.format_text([result], no_color=True)
        self.assertIn("app.py", text)

    def test_grades(self):
        self.assertEqual(gradiocheck.letter_grade(100), "A+")
        self.assertEqual(gradiocheck.letter_grade(50), "F")


class TestCLI(unittest.TestCase):
    """Test CLI."""

    def test_no_args(self):
        ret = gradiocheck.main([])
        self.assertEqual(ret, 0)

    def test_scan_file(self):
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as f:
            f.write("import gradio as gr\ndemo = gr.Interface(fn=lambda x:x, inputs='text', outputs='text')\n")
            path = f.name
        try:
            ret = gradiocheck.main([path, "--no-color"])
            self.assertEqual(ret, 0)
        finally:
            os.unlink(path)

    def test_check_mode_fail(self):
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as f:
            f.write("""
import gradio as gr
demo = gr.Interface(fn=lambda x: eval(x), inputs="text", outputs="text")
demo.launch(share=True)
""")
            path = f.name
        try:
            ret = gradiocheck.main([path, "--check", "--min-score", "90", "--no-color"])
            self.assertEqual(ret, 1)
        finally:
            os.unlink(path)

    def test_ignore_rules(self):
        import io as _io
        import contextlib

        with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as f:
            f.write("import gradio as gr\ndemo = gr.Interface(fn=lambda x:x, inputs='text', outputs='text')\ndemo.launch(share=True)\n")
            path = f.name
        try:
            buf = _io.StringIO()
            with contextlib.redirect_stdout(buf):
                gradiocheck.main([path, "--json", "--ignore", "GC01"])
            output = json.loads(buf.getvalue())
            rules = [f["rule"] for f in output["results"][0]["findings"]]
            self.assertNotIn("GC01", rules)
        finally:
            os.unlink(path)


class TestNonGradioFile(unittest.TestCase):
    """Test handling of non-Gradio/Streamlit files."""

    def test_skip_regular_python(self):
        content = """
def hello():
    print("Hello, world!")

if __name__ == "__main__":
    hello()
"""
        result = gradiocheck.audit_file("app.py", content=content)
        self.assertTrue(result.metadata.get("skipped"))


class TestEdgeCases(unittest.TestCase):
    """Edge cases."""

    def test_syntax_error(self):
        content = "import gradio as gr\ndef broken(\n"
        result = gradiocheck.audit_file("app.py", content=content)
        self.assertTrue(result.error)

    def test_empty_file(self):
        content = ""
        result = gradiocheck.audit_file("app.py", content=content)
        self.assertTrue(result.metadata.get("skipped"))


if __name__ == "__main__":
    unittest.main()
