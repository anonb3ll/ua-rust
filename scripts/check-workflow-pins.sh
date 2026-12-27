#!/usr/bin/env bash
# Verify that every third-party `uses:` reference in .github/workflows/ is
# pinned to a full 40-character commit SHA (or a docker://...@sha256:... digest).
# Local actions and local reusable workflows (`./...`) are exempt.
#
# Usage: scripts/check-workflow-pins.sh [workflows-dir]
set -euo pipefail

workflows_dir="${1:-.github/workflows}"

exec python3 -I - "$workflows_dir" <<'PY'
import os
import re
import sys

SHA_PIN_RE = re.compile(r"^[^\s@]+@[0-9a-f]{40}$")
DOCKER_PIN_RE = re.compile(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}$")
BLOCK_HEADER_RE = re.compile(r"^([|>])([+-]?[1-9]?|[1-9]?[+-]?)(?:[ \t]+(?:#.*)?)?$")
ANCHOR_NAME_RE = re.compile(r"^[^\s,\[\]{}]+")
TAG_RE = re.compile(r"^(?:!<[^>]+>|![^\s,\[\]{}]*)")

MAX_ALIAS_DEPTH = 32


class YamlError(Exception):
    def __init__(self, message, line):
        super().__init__(message)
        self.line = line


class Node:
    __slots__ = ("value", "line", "quoted")

    def __init__(self, value, line, quoted=False):
        self.value = value
        self.line = line
        self.quoted = quoted


class Mapping(list):
    """Ordered list of (key_node, val_node) pairs preserving duplicate keys."""


def is_doc_start(line):
    return line == "---" or (line.startswith("---") and line[3] in " \t")


def is_doc_end(line):
    return line == "..." or (line.startswith("...") and line[3] in " \t")


def split_plain_comment(text):
    """Strip a YAML comment (`#` at start or preceded by space/tab)."""
    for idx, ch in enumerate(text):
        if ch == "#" and (idx == 0 or text[idx - 1] in " \t"):
            return text[:idx].rstrip(" \t"), True
    return text.rstrip(" \t"), False


def plain_scalar_value(text):
    if text in ("", "null", "Null", "NULL", "~"):
        return None
    return text


class Parser:
    def __init__(self, content):
        if content.startswith("\ufeff"):
            content = content[1:]
        content = content.replace("\r\n", "\n").replace("\r", "\n")
        self.lines = content.split("\n")
        if self.lines and self.lines[-1] == "":
            self.lines.pop()
        self.n = len(self.lines)
        self.i = 0
        self.anchors = {}

    def line_indent(self, idx):
        line = self.lines[idx]
        sp = 0
        n = len(line)
        while sp < n and line[sp] == " ":
            sp += 1
        if sp < n and line[sp] == "\t" and line.lstrip(" \t") != "":
            if not line.lstrip(" \t").startswith("#"):
                raise YamlError("tab character cannot be used for block indentation", idx + 1)
        return sp

    def is_blank_or_comment(self, idx):
        s = self.lines[idx].lstrip(" \t")
        return s == "" or s.startswith("#")

    def skip_ignorable(self):
        while self.i < self.n and self.is_blank_or_comment(self.i):
            self.i += 1

    def parse_stream(self):
        docs = []
        while True:
            self.skip_ignorable()
            if self.i >= self.n:
                break
            line = self.lines[self.i]
            if line.startswith("%"):
                self.i += 1
                continue
            if is_doc_end(line):
                self.i += 1
                continue
            self.anchors = {}
            if is_doc_start(line):
                rest = line[3:].lstrip(" \t")
                col = len(line) - len(rest)
                clean, _ = split_plain_comment(rest)
                if clean == "":
                    self.i += 1
                    self.skip_ignorable()
                    if self.i >= self.n or is_doc_start(self.lines[self.i]) or is_doc_end(self.lines[self.i]):
                        docs.append(Node(None, self.i + 1))
                        continue
                    docs.append(self.parse_block_node(self.line_indent(self.i), parent_indent=-1))
                else:
                    docs.append(self.parse_inline_value(self.i, col, parent_indent=-1))
            else:
                docs.append(self.parse_block_node(self.line_indent(self.i), parent_indent=-1))
            self.skip_ignorable()
            if self.i < self.n and not is_doc_start(self.lines[self.i]) and not is_doc_end(self.lines[self.i]):
                raise YamlError("unexpected content or indentation", self.i + 1)
        return docs

    def parse_properties(self, text, col, line_no):
        anchor = None
        while text:
            if text[0] == "&":
                m = ANCHOR_NAME_RE.match(text[1:])
                if not m:
                    raise YamlError("empty anchor name", line_no)
                anchor = m.group(0)
                adv = 1 + len(anchor)
                text = text[adv:]
                col += adv
            elif text[0] == "!":
                m = TAG_RE.match(text)
                if not m:
                    raise YamlError("invalid YAML tag", line_no)
                adv = len(m.group(0))
                text = text[adv:]
                col += adv
            else:
                break
            stripped = text.lstrip(" \t")
            col += len(text) - len(stripped)
            text = stripped
        return anchor, text, col

    def _scan_single_quoted(self, idx, col):
        start_line = idx + 1
        line = self.lines[idx]
        assert line[col] == "'"
        col += 1
        out = []
        while True:
            line = self.lines[idx]
            n = len(line)
            if col >= n:
                # Line break inside single-quoted string
                if out and out[-1]:
                    out[-1] = out[-1].rstrip(" \t")
                idx += 1
                empty = 0
                while idx < self.n and self.lines[idx].strip(" \t") == "":
                    empty += 1
                    idx += 1
                if idx >= self.n:
                    raise YamlError("unterminated single-quoted string", start_line)
                line = self.lines[idx]
                col = len(line) - len(line.lstrip(" \t"))
                out.append("\n" * empty if empty > 0 else " ")
                continue
            ch = line[col]
            if ch == "'":
                if col + 1 < n and line[col + 1] == "'":
                    out.append("'")
                    col += 2
                else:
                    return "".join(out), idx, col + 1
            else:
                start = col
                while col < n and line[col] != "'":
                    col += 1
                out.append(line[start:col])

    def _scan_double_quoted(self, idx, col):
        start_line = idx + 1
        line = self.lines[idx]
        assert line[col] == '"'
        col += 1
        out = []
        escapes = {
            "0": "\x00",
            "a": "\x07",
            "b": "\x08",
            "t": "\t",
            "\t": "\t",
            "n": "\n",
            "v": "\x0b",
            "f": "\x0c",
            "r": "\r",
            "e": "\x1b",
            " ": " ",
            '"': '"',
            "/": "/",
            "\\": "\\",
            "N": "\x85",
            "_": "\xa0",
            "L": "\u2028",
            "P": "\u2029",
        }
        escaped_tail = False
        while True:
            line = self.lines[idx]
            n = len(line)
            if col >= n:
                if out and not escaped_tail:
                    out[-1] = out[-1].rstrip(" \t")
                idx += 1
                empty = 0
                while idx < self.n and self.lines[idx].strip(" \t") == "":
                    empty += 1
                    idx += 1
                if idx >= self.n:
                    raise YamlError("unterminated double-quoted string", start_line)
                line = self.lines[idx]
                col = len(line) - len(line.lstrip(" \t"))
                out.append("\n" * empty if empty > 0 else " ")
                escaped_tail = False
                continue
            ch = line[col]
            if ch == '"':
                return "".join(out), idx, col + 1
            if ch == "\\":
                col += 1
                if col >= n:
                    # Escaped line break: skip newline and leading ws on next line
                    idx += 1
                    if idx >= self.n:
                        raise YamlError("unterminated double-quoted string", start_line)
                    line = self.lines[idx]
                    col = len(line) - len(line.lstrip(" \t"))
                    escaped_tail = True
                    continue
                esc = line[col]
                if esc in escapes:
                    out.append(escapes[esc])
                    col += 1
                    escaped_tail = True
                elif esc in ("x", "u", "U"):
                    width = {"x": 2, "u": 4, "U": 8}[esc]
                    hex_part = line[col + 1 : col + 1 + width]
                    if len(hex_part) != width or not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        raise YamlError(f"invalid \\{esc} escape sequence", idx + 1)
                    out.append(chr(int(hex_part, 16)))
                    col += 1 + width
                    escaped_tail = True
                else:
                    raise YamlError(f"unknown escape sequence \\{esc}", idx + 1)
            else:
                start = col
                while col < n and line[col] not in ('"', "\\"):
                    col += 1
                out.append(line[start:col])
                escaped_tail = False

    def _check_trailing_comment(self, idx, col):
        rest = self.lines[idx][col:].lstrip(" \t")
        if rest and not rest.startswith("#"):
            raise YamlError(f"unexpected trailing content: {rest!r}", idx + 1)

    def _try_split_mapping_key(self, idx, col):
        """If line[idx][col:] starts a block mapping key, return
        (key_node, key_anchor, next_idx, after_colon_col). Otherwise None."""
        line = self.lines[idx]
        text = line[col:]
        if not text:
            return None
        key_anchor, ktext, kcol = self.parse_properties(text, col, idx + 1)
        if not ktext:
            return None
        first = ktext[0]
        if first in ('"', "'"):
            if first == '"':
                key_str, end_idx, end_col = self._scan_double_quoted(idx, kcol)
            else:
                key_str, end_idx, end_col = self._scan_single_quoted(idx, kcol)
            after = self.lines[end_idx][end_col:]
            ws_len = len(after) - len(after.lstrip(" \t"))
            pos = end_col + ws_len
            end_line = self.lines[end_idx]
            if pos < len(end_line) and end_line[pos] == ":":
                if pos + 1 == len(end_line) or end_line[pos + 1] in " \t":
                    return Node(key_str, idx + 1, quoted=True), key_anchor, end_idx, pos + 1
            return None
        if first in ("{", "[", "|", ">", "*"):
            return None
        if first == "-" and (len(ktext) == 1 or ktext[1] in " \t"):
            return None
        if first == "?" and (len(ktext) == 1 or ktext[1] in " \t"):
            return None
        # Plain key scan on this line
        for j, ch in enumerate(ktext):
            if ch == "#" and (j == 0 or ktext[j - 1] in " \t"):
                return None
            if ch == ":" and (j + 1 == len(ktext) or ktext[j + 1] in " \t"):
                key_str = ktext[:j].rstrip(" \t")
                return Node(plain_scalar_value(key_str), idx + 1, quoted=False), key_anchor, idx, kcol + j + 1
        return None

    def _is_seq_entry(self, text):
        return text == "-" or (len(text) >= 2 and text[0] == "-" and text[1] in " \t")

    def _is_explicit_key(self, text):
        return text == "?" or (len(text) >= 2 and text[0] == "?" and text[1] in " \t")

    def _is_explicit_val(self, text):
        return text == ":" or (len(text) >= 2 and text[0] == ":" and text[1] in " \t")

    def parse_block_node(self, indent, parent_indent):
        self.skip_ignorable()
        if self.i >= self.n:
            return Node(None, self.n)
        line = self.lines[self.i]
        if is_doc_start(line) or is_doc_end(line):
            return Node(None, self.i + 1)
        cur_indent = self.line_indent(self.i)
        if cur_indent < indent:
            return Node(None, self.i + 1)
        text = line[cur_indent:]

        if self._is_seq_entry(text):
            return self.parse_block_sequence(cur_indent)

        if self._is_explicit_key(text) or self._try_split_mapping_key(self.i, cur_indent) is not None:
            return self.parse_block_mapping(cur_indent)

        # Leading standalone anchor/tag line applying to a following block node
        anchor, rest, col = self.parse_properties(text, cur_indent, self.i + 1)
        if anchor is not None or col != cur_indent:
            clean, _ = split_plain_comment(rest)
            if clean == "":
                start_line = self.i + 1
                self.i += 1
                self.skip_ignorable()
                if self.i >= self.n or is_doc_start(self.lines[self.i]) or is_doc_end(self.lines[self.i]):
                    node = Node(None, start_line)
                else:
                    next_indent = self.line_indent(self.i)
                    if next_indent > parent_indent:
                        node = self.parse_block_node(next_indent, parent_indent)
                    else:
                        node = Node(None, start_line)
                if anchor is not None:
                    self.anchors[anchor] = node
                return node
            node = self.parse_inline_value(self.i, col, parent_indent=parent_indent)
            if anchor is not None:
                self.anchors[anchor] = node
            return node

        return self.parse_inline_value(self.i, cur_indent, parent_indent=parent_indent)

    def parse_block_sequence(self, seq_indent, first_line_inline_col=None):
        items = []
        start_line = self.i + 1
        first = True
        while True:
            if not first:
                self.skip_ignorable()
            if self.i >= self.n:
                break
            line = self.lines[self.i]
            if is_doc_start(line) or is_doc_end(line):
                break
            if first and first_line_inline_col is not None:
                cur_col = first_line_inline_col
            else:
                cur_col = self.line_indent(self.i)
                if cur_col != seq_indent:
                    break
            text = line[cur_col:]
            if not self._is_seq_entry(text):
                break
            first = False
            item_line = self.i + 1
            after_dash = line[cur_col + 1 :]
            ws_len = len(after_dash) - len(after_dash.lstrip(" \t"))
            val_col = cur_col + 1 + ws_len
            rest = after_dash[ws_len:]
            clean, _ = split_plain_comment(rest)
            if clean == "":
                self.i += 1
                self.skip_ignorable()
                if self.i >= self.n or is_doc_start(self.lines[self.i]) or is_doc_end(self.lines[self.i]):
                    items.append(Node(None, item_line))
                else:
                    next_indent = self.line_indent(self.i)
                    if next_indent > seq_indent:
                        items.append(self.parse_block_node(next_indent, parent_indent=seq_indent))
                    else:
                        items.append(Node(None, item_line))
            elif self._is_seq_entry(rest):
                items.append(self.parse_block_sequence(val_col, first_line_inline_col=val_col))
            elif self._is_explicit_key(rest) or self._try_split_mapping_key(self.i, val_col) is not None:
                items.append(self.parse_block_mapping(val_col, first_line_inline_col=val_col))
            else:
                items.append(self.parse_inline_value(self.i, val_col, parent_indent=seq_indent))
        return Node(items, start_line)

    def _finalize_mapping(self, explicit_pairs, merge_sources, start_line):
        result = Mapping(explicit_pairs)
        seen = {k.value for k, _ in explicit_pairs if isinstance(k.value, str)}
        for src_node, merge_line in merge_sources:
            sources = []
            if isinstance(src_node.value, Mapping):
                sources = [src_node.value]
            elif isinstance(src_node.value, list):
                for elem in src_node.value:
                    if isinstance(elem.value, Mapping):
                        sources.append(elem.value)
            for m in sources:
                for mk, mv in m:
                    if isinstance(mk.value, str) and mk.value in seen:
                        continue
                    if isinstance(mk.value, str):
                        seen.add(mk.value)
                    result.append((Node(mk.value, merge_line, mk.quoted), Node(mv.value, merge_line, mv.quoted)))
        return Node(result, start_line)

    def parse_block_mapping(self, map_indent, first_line_inline_col=None):
        explicit_pairs = []
        merge_sources = []
        start_line = self.i + 1
        first = True
        while True:
            if not first:
                self.skip_ignorable()
            if self.i >= self.n:
                break
            line = self.lines[self.i]
            if is_doc_start(line) or is_doc_end(line):
                break
            if first and first_line_inline_col is not None:
                cur_col = first_line_inline_col
            else:
                cur_col = self.line_indent(self.i)
                if cur_col != map_indent:
                    break
            text = line[cur_col:]
            first = False

            if self._is_explicit_key(text):
                key_line = self.i + 1
                after_q = line[cur_col + 1 :]
                ws_len = len(after_q) - len(after_q.lstrip(" \t"))
                val_col = cur_col + 1 + ws_len
                rest = after_q[ws_len:]
                clean, _ = split_plain_comment(rest)
                if clean == "":
                    self.i += 1
                    self.skip_ignorable()
                    if self.i < self.n and self.line_indent(self.i) > map_indent:
                        key_node = self.parse_block_node(self.line_indent(self.i), parent_indent=map_indent)
                    else:
                        key_node = Node(None, key_line)
                else:
                    key_node = self.parse_inline_value(self.i, val_col, parent_indent=map_indent)
                self.skip_ignorable()
                if (
                    self.i < self.n
                    and not is_doc_start(self.lines[self.i])
                    and not is_doc_end(self.lines[self.i])
                    and self.line_indent(self.i) == map_indent
                    and self._is_explicit_val(self.lines[self.i][map_indent:])
                ):
                    val_node = self._parse_after_colon(self.i, map_indent + 1, map_indent, self.i + 1)
                else:
                    val_node = Node(None, key_node.line)
                if not key_node.quoted and key_node.value == "<<":
                    merge_sources.append((val_node, key_node.line))
                else:
                    explicit_pairs.append((key_node, val_node))
                continue

            split = self._try_split_mapping_key(self.i, cur_col)
            if split is None:
                break
            key_node, key_anchor, colon_idx, after_colon_col = split
            if key_anchor is not None:
                self.anchors[key_anchor] = key_node
            val_node = self._parse_after_colon(colon_idx, after_colon_col, map_indent, key_node.line)
            if not key_node.quoted and key_node.value == "<<":
                merge_sources.append((val_node, key_node.line))
            else:
                explicit_pairs.append((key_node, val_node))

        return self._finalize_mapping(explicit_pairs, merge_sources, start_line)

    def _parse_after_colon(self, idx, after_colon_col, key_indent, key_line):
        line = self.lines[idx]
        rest = line[after_colon_col:]
        ws_len = len(rest) - len(rest.lstrip(" \t"))
        val_col = after_colon_col + ws_len
        rest = rest[ws_len:]

        anchor, rest, val_col = self.parse_properties(rest, val_col, idx + 1)
        clean, _ = split_plain_comment(rest)
        if clean == "":
            self.i = idx + 1
            self.skip_ignorable()
            if self.i >= self.n or is_doc_start(self.lines[self.i]) or is_doc_end(self.lines[self.i]):
                node = Node(None, key_line)
            else:
                next_indent = self.line_indent(self.i)
                next_text = self.lines[self.i][next_indent:]
                if next_indent > key_indent:
                    node = self.parse_block_node(next_indent, parent_indent=key_indent)
                elif next_indent == key_indent and self._is_seq_entry(next_text):
                    node = self.parse_block_sequence(next_indent)
                else:
                    node = Node(None, key_line)
        else:
            node = self.parse_inline_value(idx, val_col, parent_indent=key_indent)

        if anchor is not None:
            self.anchors[anchor] = node
        return node

    def parse_inline_value(self, idx, col, parent_indent):
        line = self.lines[idx]
        text = line[col:]
        anchor, text, col = self.parse_properties(text, col, idx + 1)
        if not text or text.startswith("#"):
            self.i = idx + 1
            node = Node(None, idx + 1)
        elif text[0] in ("|", ">"):
            node = self._parse_block_scalar(idx, text, parent_indent)
        elif text[0] in ("{", "["):
            node, end_idx, end_col = self._parse_flow_node(idx, col)
            self._check_trailing_comment(end_idx, end_col)
            self.i = end_idx + 1
        elif text[0] == '"':
            val, end_idx, end_col = self._scan_double_quoted(idx, col)
            self._check_trailing_comment(end_idx, end_col)
            self.i = end_idx + 1
            node = Node(val, idx + 1, quoted=True)
        elif text[0] == "'":
            val, end_idx, end_col = self._scan_single_quoted(idx, col)
            self._check_trailing_comment(end_idx, end_col)
            self.i = end_idx + 1
            node = Node(val, idx + 1, quoted=True)
        elif text[0] == "*":
            node = self._parse_alias_inline(idx, text)
            self.i = idx + 1
        else:
            node = self._parse_plain_block_scalar(idx, col, parent_indent)

        if anchor is not None:
            self.anchors[anchor] = node
        return node

    def _parse_alias_inline(self, idx, text):
        m = ANCHOR_NAME_RE.match(text[1:])
        if not m:
            raise YamlError("empty alias name", idx + 1)
        name = m.group(0)
        rest = text[1 + len(name) :].lstrip(" \t")
        if rest and not rest.startswith("#"):
            raise YamlError(f"unexpected content after alias *{name}", idx + 1)
        if name not in self.anchors:
            raise YamlError(f"undefined alias *{name}", idx + 1)
        target = self.anchors[name]
        return Node(target.value, idx + 1, quoted=target.quoted)

    def _parse_plain_block_scalar(self, idx, col, parent_indent):
        start_line = idx + 1
        first, had_comment = split_plain_comment(self.lines[idx][col:])
        parts = [first]
        self.i = idx + 1
        if not had_comment:
            pending_empty = 0
            while self.i < self.n:
                line = self.lines[self.i]
                if is_doc_start(line) or is_doc_end(line):
                    break
                if line.strip(" \t") == "":
                    pending_empty += 1
                    self.i += 1
                    continue
                if line.lstrip(" \t").startswith("#"):
                    break
                ind = self.line_indent(self.i)
                if ind <= parent_indent:
                    break
                cont, cont_comment = split_plain_comment(line[ind:])
                if pending_empty > 0:
                    parts.append("\n" * pending_empty + cont)
                    pending_empty = 0
                else:
                    parts.append(" " + cont)
                self.i += 1
                if cont_comment:
                    break
        value = "".join(parts)
        return Node(plain_scalar_value(value), start_line, quoted=False)

    def _parse_block_scalar(self, idx, header, parent_indent):
        start_line = idx + 1
        m = BLOCK_HEADER_RE.match(header)
        if not m:
            raise YamlError(f"invalid block scalar header: {header!r}", start_line)
        style = m.group(1)
        mods = m.group(2)
        chomp = "clip"
        explicit_indent = None
        for ch in mods:
            if ch == "-":
                chomp = "strip"
            elif ch == "+":
                chomp = "keep"
            elif "1" <= ch <= "9":
                explicit_indent = int(ch)

        self.i = idx + 1
        if explicit_indent is not None:
            content_indent = max(parent_indent, 0) + explicit_indent
        else:
            content_indent = None
            scan = self.i
            while scan < self.n:
                ln = self.lines[scan]
                if is_doc_start(ln) or is_doc_end(ln):
                    break
                sp = len(ln) - len(ln.lstrip(" "))
                if sp == len(ln):
                    scan += 1
                    continue
                if sp <= parent_indent:
                    break
                content_indent = sp
                break

        raw_lines = []
        first_content_line = None
        while self.i < self.n:
            ln = self.lines[self.i]
            if is_doc_start(ln) or is_doc_end(ln):
                break
            sp = len(ln) - len(ln.lstrip(" "))
            if sp == len(ln):
                raw_lines.append((True, ln))
                self.i += 1
                continue
            if content_indent is None or sp < content_indent:
                break
            if first_content_line is None:
                first_content_line = self.i + 1
            raw_lines.append((False, ln[content_indent:]))
            self.i += 1

        # Trim trailing blank lines for chomping
        trailing_empty = 0
        while raw_lines and raw_lines[-1][0]:
            raw_lines.pop()
            trailing_empty += 1

        if not raw_lines:
            text = "\n" * trailing_empty if chomp == "keep" else ""
            return Node(text, start_line, quoted=True)

        body_lines = []
        for is_blank, ln in raw_lines:
            if is_blank:
                if content_indent is not None and len(ln) > content_indent:
                    body_lines.append(ln[content_indent:])
                else:
                    body_lines.append("")
            else:
                body_lines.append(ln)

        if style == "|":
            body = "\n".join(body_lines)
        else:
            # Folded scalar (`>`): between two normal lines, k=0 blanks fold to
            # a space and k>=1 blanks fold to k newlines; adjacent to a
            # more-indented line, newlines are preserved (k+1 newlines).
            out = []
            blanks = 0
            prev_line = None
            for bl in body_lines:
                if bl == "":
                    blanks += 1
                    continue
                if prev_line is None:
                    if blanks:
                        out.append("\n" * blanks)
                else:
                    prev_more = prev_line[0] in (" ", "\t")
                    curr_more = bl[0] in (" ", "\t")
                    if prev_more or curr_more:
                        out.append("\n" * (blanks + 1))
                    elif blanks == 0:
                        out.append(" ")
                    else:
                        out.append("\n" * blanks)
                out.append(bl)
                prev_line = bl
                blanks = 0
            body = "".join(out)

        if chomp == "strip":
            suffix = ""
        elif chomp == "keep":
            suffix = "\n" * (1 + trailing_empty)
        else:
            suffix = "\n"
        return Node(body + suffix, first_content_line or start_line, quoted=True)

    # ---- Flow collection parser ----

    def _flow_skip_ws(self, idx, col):
        while idx < self.n:
            line = self.lines[idx]
            n = len(line)
            while col < n and line[col] in " \t":
                col += 1
            if col >= n or line[col] == "#":
                idx += 1
                col = 0
                continue
            return idx, col
        return idx, col

    def _parse_flow_node(self, idx, col, depth=0):
        if depth > MAX_ALIAS_DEPTH:
            raise YamlError("maximum nesting depth exceeded in flow collection", idx + 1)
        idx, col = self._flow_skip_ws(idx, col)
        if idx >= self.n:
            raise YamlError("unexpected end of input in flow collection", self.n)
        start_line = idx + 1
        anchor = None
        while idx < self.n:
            line = self.lines[idx]
            ch = line[col]
            if ch == "&":
                m = ANCHOR_NAME_RE.match(line[col + 1 :])
                if not m:
                    raise YamlError("empty anchor name", idx + 1)
                anchor = m.group(0)
                col += 1 + len(anchor)
                idx, col = self._flow_skip_ws(idx, col)
            elif ch == "!":
                m = TAG_RE.match(line[col:])
                if not m:
                    raise YamlError("invalid YAML tag", idx + 1)
                col += len(m.group(0))
                idx, col = self._flow_skip_ws(idx, col)
            else:
                break
        if idx >= self.n:
            node = Node(None, start_line)
            if anchor is not None:
                self.anchors[anchor] = node
            return node, idx, col

        ch = self.lines[idx][col]
        if ch == "{":
            node, idx, col = self._parse_flow_mapping(idx, col, depth + 1)
        elif ch == "[":
            node, idx, col = self._parse_flow_sequence(idx, col, depth + 1)
        elif ch == '"':
            val, idx, col = self._scan_double_quoted(idx, col)
            node = Node(val, start_line, quoted=True)
        elif ch == "'":
            val, idx, col = self._scan_single_quoted(idx, col)
            node = Node(val, start_line, quoted=True)
        elif ch == "*":
            m = ANCHOR_NAME_RE.match(self.lines[idx][col + 1 :])
            if not m:
                raise YamlError("empty alias name", idx + 1)
            name = m.group(0)
            col += 1 + len(name)
            if name not in self.anchors:
                raise YamlError(f"undefined alias *{name}", idx + 1)
            target = self.anchors[name]
            node = Node(target.value, start_line, quoted=target.quoted)
        elif ch in (",", "]", "}"):
            node = Node(None, start_line)
        else:
            node, idx, col = self._parse_flow_plain(idx, col)

        if anchor is not None:
            self.anchors[anchor] = node
        return node, idx, col

    def _parse_flow_plain(self, idx, col):
        start_line = idx + 1
        parts = []
        pending_empty = 0
        while idx < self.n:
            line = self.lines[idx]
            n = len(line)
            buf_start = col
            stopped = False
            while col < n:
                ch = line[col]
                if ch in (",", "[", "]", "{", "}"):
                    stopped = True
                    break
                if ch == "#" and col > 0 and line[col - 1] in " \t":
                    stopped = True
                    break
                if ch == ":" and (col + 1 == n or line[col + 1] in " \t,[]{}"):
                    stopped = True
                    break
                col += 1
            seg = line[buf_start:col].rstrip(" \t")
            if seg:
                if parts:
                    parts.append("\n" * pending_empty if pending_empty > 0 else " ")
                parts.append(seg)
                pending_empty = 0
            if stopped:
                break
            # Continue onto next line if flow plain scalar wraps
            idx += 1
            col = 0
            while idx < self.n and self.lines[idx].strip(" \t") == "":
                pending_empty += 1
                idx += 1
            if idx >= self.n:
                break
            nxt = self.lines[idx]
            col = len(nxt) - len(nxt.lstrip(" \t"))
            if col < len(nxt) and (nxt[col] in (",", "[", "]", "{", "}", "#")):
                break
        return Node(plain_scalar_value("".join(parts)), start_line, quoted=False), idx, col

    def _is_flow_colon(self, idx, col, key_quoted):
        if idx >= self.n:
            return False
        line = self.lines[idx]
        if col >= len(line) or line[col] != ":":
            return False
        if key_quoted:
            return True
        return col + 1 == len(line) or line[col + 1] in " \t,[]{}"

    def _parse_flow_sequence(self, idx, col, depth):
        start_line = idx + 1
        assert self.lines[idx][col] == "["
        col += 1
        items = []
        while True:
            idx, col = self._flow_skip_ws(idx, col)
            if idx >= self.n:
                raise YamlError("unterminated flow sequence", start_line)
            if self.lines[idx][col] == "]":
                return Node(items, start_line), idx, col + 1
            node, idx, col = self._parse_flow_node(idx, col, depth)
            idx, col = self._flow_skip_ws(idx, col)
            if self._is_flow_colon(idx, col, node.quoted):
                # Single-pair implicit mapping inside flow sequence
                col += 1
                idx, col = self._flow_skip_ws(idx, col)
                if idx < self.n and self.lines[idx][col] in (",", "]"):
                    val_node = Node(None, node.line)
                else:
                    val_node, idx, col = self._parse_flow_node(idx, col, depth)
                node = Node(Mapping([(node, val_node)]), node.line)
                idx, col = self._flow_skip_ws(idx, col)
            items.append(node)
            if idx >= self.n:
                raise YamlError("unterminated flow sequence", start_line)
            ch = self.lines[idx][col]
            if ch == ",":
                col += 1
            elif ch == "]":
                return Node(items, start_line), idx, col + 1
            else:
                raise YamlError(f"expected ',' or ']' in flow sequence, got {ch!r}", idx + 1)

    def _parse_flow_mapping(self, idx, col, depth):
        start_line = idx + 1
        assert self.lines[idx][col] == "{"
        col += 1
        explicit_pairs = []
        merge_sources = []
        while True:
            idx, col = self._flow_skip_ws(idx, col)
            if idx >= self.n:
                raise YamlError("unterminated flow mapping", start_line)
            if self.lines[idx][col] == "}":
                return self._finalize_mapping(explicit_pairs, merge_sources, start_line), idx, col + 1
            line = self.lines[idx]
            if line[col] == "?" and (col + 1 == len(line) or line[col + 1] in " \t,[]{}"):
                col += 1
                idx, col = self._flow_skip_ws(idx, col)
            if idx < self.n and self.lines[idx][col] == ":":
                key_node = Node(None, idx + 1)
            else:
                key_node, idx, col = self._parse_flow_node(idx, col, depth)
            idx, col = self._flow_skip_ws(idx, col)
            if self._is_flow_colon(idx, col, key_node.quoted):
                col += 1
                idx, col = self._flow_skip_ws(idx, col)
                if idx < self.n and self.lines[idx][col] in (",", "}"):
                    val_node = Node(None, key_node.line)
                else:
                    val_node, idx, col = self._parse_flow_node(idx, col, depth)
            else:
                val_node = Node(None, key_node.line)
            if not key_node.quoted and key_node.value == "<<":
                merge_sources.append((val_node, key_node.line))
            else:
                explicit_pairs.append((key_node, val_node))
            idx, col = self._flow_skip_ws(idx, col)
            if idx >= self.n:
                raise YamlError("unterminated flow mapping", start_line)
            ch = self.lines[idx][col]
            if ch == ",":
                col += 1
            elif ch == "}":
                return self._finalize_mapping(explicit_pairs, merge_sources, start_line), idx, col + 1
            else:
                raise YamlError(f"expected ',' or '}}' in flow mapping, got {ch!r}", idx + 1)


def is_pinned_ref(ref):
    if ref.startswith("./"):
        return len(ref) > 2 and "\n" not in ref and "\r" not in ref
    if ref.startswith("docker://"):
        return bool(DOCKER_PIN_RE.match(ref))
    return bool(SHA_PIN_RE.match(ref))


def format_ref_for_error(val):
    if not isinstance(val, str):
        return "<empty>" if val is None else f"<{type(val).__name__}>"
    ref = val.strip()
    if not ref:
        return "<empty>"
    return ref.replace("\r", "\\r").replace("\n", "\\n")


def iter_uses_nodes(doc_node):
    """Yield (val_node, key_line) for every jobs.<id>.uses and jobs.<id>.steps[].uses."""
    if not isinstance(doc_node.value, Mapping):
        return
    for top_k, top_v in doc_node.value:
        if top_k.value != "jobs" or not isinstance(top_v.value, Mapping):
            continue
        for _, job_v in top_v.value:
            if not isinstance(job_v.value, Mapping):
                continue
            for jk, jv in job_v.value:
                if jk.value == "uses":
                    yield jv, jk.line
                elif jk.value == "steps" and isinstance(jv.value, list):
                    for step in jv.value:
                        if not isinstance(step.value, Mapping):
                            continue
                        for sk, sv in step.value:
                            if sk.value == "uses":
                                yield sv, sk.line


def check_file(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except OSError as exc:
        print(f"::error file={path},line=1::failed to read workflow: {exc}", file=sys.stderr)
        return False

    try:
        docs = Parser(content).parse_stream()
    except YamlError as exc:
        print(f"::error file={path},line={exc.line}::failed to parse workflow YAML: {exc}", file=sys.stderr)
        return False

    ok = True
    for doc in docs:
        for val_node, key_line in iter_uses_nodes(doc):
            val = val_node.value
            if not isinstance(val, str) or not is_pinned_ref(val.strip()):
                display = format_ref_for_error(val)
                lineno = val_node.line if val_node.value is not None else key_line
                print(
                    f"::error file={path},line={lineno}::unpinned GitHub Action reference: {display} (pin to a 40-char commit SHA)",
                    file=sys.stderr,
                )
                ok = False
    return ok


def main():
    workflows_dir = sys.argv[1]
    if not os.path.isdir(workflows_dir):
        print(f"workflow-pins: workflows directory not found: {workflows_dir}", file=sys.stderr)
        return 1

    files = sorted(
        os.path.join(workflows_dir, name)
        for name in os.listdir(workflows_dir)
        if name.endswith((".yml", ".yaml")) and os.path.isfile(os.path.join(workflows_dir, name))
    )

    fail = False
    for wf in files:
        if not check_file(wf):
            fail = True

    if fail:
        return 1
    print("workflow-pins: all GitHub Actions references are SHA-pinned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
