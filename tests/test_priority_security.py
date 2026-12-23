from __future__ import annotations
import json
import sys
import tempfile
import unittest
from pathlib import Path
from kiwi_code_audit.scanner import scan_project
from kiwi_code_audit.evidence import dependencies
from kiwi_code_audit.planner import plan_project

class PrioritySecurityTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
    def ids(self,name,content):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(content)
        r=scan_project(self.root)
        self.assertTrue(r["complete"],r["incomplete_reasons"])
        return {x["id"] for x in r["findings"]}
    def test_input_http(self):
        self.assertIn("KCA118",self.ids("a.py","import requests as r\nx=input()\nr.get(url=x)"))
    def test_input_http_safe_constant(self):
        self.assertNotIn("KCA118",self.ids("a.py","import requests\nx=input()\nrequests.get('https://example.invalid', params={'search':x})"))
    def test_input_http_request_verb(self):
        self.assertIn("KCA118",self.ids("a.py","import httpx\nhttpx.request('GET',input())"))
    def test_http_shadow(self):
        self.assertNotIn("KCA118",self.ids("a.py","import requests\ndef f(requests):\n requests.get(input())"))
    def test_nested_and_conditional_aliases(self):
        examples=[
            ("import requests\ndef f(requests):\n def g():\n  requests.get(input())",False),
            ("import requests\ndef f():\n def g():\n  requests.get(input())",True),
            ("import requests\nif condition:\n requests=other\nrequests.get(input())",False),
        ]
        for source,expected in examples:
            with self.subTest(source=source):
                self.assertEqual("KCA118" in self.ids("a.py",source),expected)
        self.assertNotIn("KCA119",self.ids("a.py","def f(open):\n def g():\n  open(input())"))
    def test_input_path(self):
        self.assertIn("KCA119",self.ids("a.py","p=input()\nopen(file=p)"))
    def test_path_constant(self):
        self.assertNotIn("KCA119",self.ids("a.py","p=input()\nopen('data.txt').write(p)"))
    def test_template(self):
        self.assertIn("KCA120",self.ids("a.py","from flask import render_template_string\nrender_template_string(input())"))
    def test_template_data_not_template(self):
        self.assertNotIn("KCA120",self.ids("a.py","from flask import render_template_string\nrender_template_string('{{ x }}', x=input())"))
    def test_unsafe_deserialization(self):
        self.assertIn("KCA121",self.ids("a.py","import pickle\npickle.loads(input().encode())"))
    def test_fixed_deserialization(self):
        self.assertNotIn("KCA121",self.ids("a.py","import pickle\npickle.loads(b'fixed')"))
    def test_more_cross_language_rules(self):
        rows=[
            ("app.js","target.postMessage(value, '*')","KCA205"),
            ("app.js","webPreferences: { nodeIntegration: true }","KCA206"),
            ("app.js","contextIsolation:false","KCA207"),
            ("app.js","webSecurity: false","KCA208"),
            ("app.tsx","<div dangerouslySetInnerHTML={value} />","KCA209"),
            ("app.rs",'Command::new("bash")',"KCA303"),
            ("app.cs","UseShellExecute = true;","KCA404"),
            ("app.cs",'new SqlCommand($"SELECT {value}");',"KCA405"),
            (".github/workflows/ci.yml","run: echo ${{ github.event.issue.title }}","KCA504"),
            ("app.go","InsecureSkipVerify: true,","KCA602"),
            ("app.go","template.HTML(value)","KCA603"),
            ("app.java","new ObjectInputStream(stream);","KCA702"),
            ("Dockerfile","RUN curl https://example.invalid/a | sh","KCA802"),
            ("AndroidManifest.xml",'<activity android:exported="true"/>',"KCA904"),
            ("a.kt","allowUniversalAccessFromFileURLs = true","KCA905"),
            ("a.cpp","strcpy(out, in);","KCA1001"),
            ("a.c","system(command);","KCA1002"),
            ("a.dart","badCertificateCallback = (c,h,p) => true;","KCA1101"),
            ("a.php","unserialize($data);","KCA1201"),
            ("a.php","shell_exec($x);","KCA1202"),
            ("a.rb","Marshal.load(data)","KCA1301"),
        ]
        for name,content,expected in rows:
            with self.subTest(expected=expected):
                self.assertIn(expected,self.ids(name,content))
    def test_cross_language_negatives(self):
        rows=[("app.js","nodeIntegration: false","KCA206"),("app.js","contextIsolation:true","KCA207"),
              ("app.go","InsecureSkipVerify: false","KCA602"),("a.cpp","// strcpy(out,in);","KCA1001"),
              ("a.dart","badCertificateCallback = (c,h,p) => false;","KCA1101"),
              (".github/workflows/ci.yml","run: echo \"$TITLE\"","KCA504")]
        for name,content,forbidden in rows:
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden,self.ids(name,content))
    def test_new_language_planning(self):
        for name in ("a.cpp","b.dart","c.php","d.rb","e.swift"):
            (self.root/name).write_text("example")
        plan=plan_project(self.root)
        self.assertTrue({"cpp","dart","php","ruby","swift"}<=set(plan["languages"]))
        self.assertIn("clang-tidy",plan["recommended_engines"])

class ExpandedDependencyTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
    def write(self,name,content):
        (self.root/name).write_text(content if isinstance(content,str) else json.dumps(content))
        return dependencies(self.root)
    def test_pipfile_exact_groups(self):
        r=self.write("Pipfile.lock",{"_meta":{},"default":{"demo":{"version":"==2.1.0"}},"develop":{"test":{"version":"==3.0"}}})
        self.assertTrue(r["complete"]); self.assertEqual(len(r["packages"]),2)
    def test_pipfile_vcs_incomplete(self):
        self.assertFalse(self.write("Pipfile.lock",{"default":{"demo":{"git":"https://private.invalid/code"}}})["complete"])
    def test_uv_registry(self):
        r=self.write("uv.lock",'version=1\n[[package]]\nname="root"\nversion="0.1"\nsource={editable="."}\n[[package]]\nname="demo"\nversion="2.0.0"\nsource={registry="https://private.example/simple"}\n')
        self.assertEqual(r["complete"],sys.version_info>=(3,11))
        if r["complete"]:self.assertEqual([x["name"] for x in r["packages"]],["demo"]);self.assertNotIn("private.example",json.dumps(r))
    def test_uv_untrusted_source(self):
        self.assertFalse(self.write("uv.lock",'[[package]]\nname="demo"\nversion="1.0"\nsource={git="https://private.invalid"}\n')["complete"])
    def test_poetry_exact(self):
        r=self.write("poetry.lock",'[[package]]\nname="demo"\nversion="1.2.0"\n')
        self.assertEqual(r["complete"],sys.version_info>=(3,11))
    def test_composer(self):
        r=self.write("composer.lock",{"packages":[{"name":"vendor/library","version":"v1.2.0","license":["MIT"]}],"packages-dev":[]})
        self.assertTrue(r["complete"]);self.assertEqual(r["packages"][0]["ecosystem"],"composer")
    def test_unresolved_version_labels(self):
        self.assertFalse(self.write("requirements.txt","demo==latest")["complete"])
        (self.root/"requirements.txt").unlink()
        self.assertFalse(self.write("composer.lock",{"packages":[{"name":"vendor/library","version":"1.0.x-dev"}],"packages-dev":[]})["complete"])
    def test_composer_dev_version_incomplete(self):
        self.assertFalse(self.write("composer.lock",{"packages":[{"name":"vendor/library","version":"dev-main"}],"packages-dev":[]})["complete"])
    def test_go_mod_requires_not_go_sum(self):
        self.write("go.sum","old.example/library v0.1.0 h1:ignored")
        r=self.write("go.mod","module example.invalid/demo\ngo 1.22\nrequire (\n example.invalid/library v1.2.3 // indirect\n)\n")
        self.assertTrue(r["complete"]);self.assertEqual(r["packages"][0]["name"],"example.invalid/library")
        self.assertEqual(len(r["packages"]),1)
    def test_go_malformed_declarations_incomplete(self):
        for content in ("", "require example.invalid/lib v1.0.0", 
                        "module example.invalid/demo\nmodule other.invalid/demo", 
                        "module example.invalid/demo\nrequire example.invalid/lib v1.0.0\nrequire example.invalid/lib v2.0.0"):
            with self.subTest(content=content):
                r=self.write("go.mod",content)
                self.assertFalse(r["complete"]);self.assertEqual(r["packages"],[])
    def test_go_replace_incomplete(self):
        r=self.write("go.mod","module example.invalid/demo\nrequire example.invalid/library v1.2.3\nreplace example.invalid/library => ../private")
        self.assertFalse(r["complete"]);self.assertEqual(r["packages"],[])
    def test_go_sum_alone_incomplete(self):
        self.assertFalse(self.write("go.sum","example.invalid/library v1.2.3 h1:ignored")["complete"])
