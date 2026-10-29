"""Tests for protaudit.neutralise (owner: Member A)."""
import re

from protaudit.neutralise import (banned_words, identifiers, leftover_names, normalise_layout,
                                  rename_identifiers, strip_comments, unexpected_identifiers)


def test_strip_comments_removes_comment_only_lines():
    src = ("/*\n * @vulnerable_at_lines: 3\n */\n"
           "contract A {\n\n"
           "    // <yes> <report> ARITHMETIC\n"
           "    uint x = 1; // possible overflow\n"
           "}\n")
    out = strip_comments(src)
    assert out == "contract A {\n\n    uint x = 1; \n}\n"
    assert "report" not in out and "vulnerable" not in out


def test_strip_comments_keeps_strings():
    src = 'string s = "http://a.b/*c*/"; // note\n'
    assert strip_comments(src) == 'string s = "http://a.b/*c*/"; \n'


def test_strip_comments_handles_crlf():
    assert strip_comments("a; // x\r\n// y\r\nb;\r\n") == "a; \nb;\n"


def test_rename_whole_words_not_members_not_strings():
    src = 'contract Count { uint count; function add(uint value) { count += msg.value; x.add(value); s = "count"; } }'
    out = rename_identifiers(src, {"Count": "C", "count": "v1", "add": "f1", "value": "p1"})
    assert out == 'contract C { uint v1; function f1(uint p1) { v1 += msg.value; x.add(p1); s = "count"; } }'


def test_rename_is_single_pass():
    # "v" -> "p2" and "map" -> "v1": the new name v1 must not be renamed again
    out = rename_identifiers("map[k] -= v;", {"map": "v1", "k": "p1", "v": "p2"})
    assert out == "v1[p1] -= p2;"


def test_normalise_layout():
    src = "\tpragma x;\n\n\n\tcontract C {\n\n\t    a;  \n\n\t}\n\n"
    assert normalise_layout(src) == "pragma x;\n\ncontract C {\n    a;\n}\n"


def test_identifiers_and_checks():
    src = "contract C { uint v1; function f1() { v1 = msg.value + 1 ether; } }"
    found = identifiers(src)
    assert ("value", True) in found and ("v1", False) in found
    assert leftover_names(src, ["value", "count"]) == []
    assert leftover_names("uint count;", ["count"]) == ["count"]
    assert banned_words("contract IntegerOverflow {}") == ["overflow"]
    kw = {"contract", "uint", "function", "msg", "ether"}
    assert unexpected_identifiers(src, re.compile(r"C|f\d+|v\d+"), kw, {"value"}) == []
    assert unexpected_identifiers("uint total;", re.compile(r"v\d+"), {"uint"}, set()) == ["total"]
