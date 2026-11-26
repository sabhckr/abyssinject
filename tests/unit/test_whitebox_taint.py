"""Taint engine semantics on small programs (extractor → call graph → engine, no database)."""

from __future__ import annotations

from abyssinject.core.config import FlowSettings
from abyssinject.whitebox.taint import CONST, Label, Val, hole, join
from tests.taint_harness import analyze

U, M, P, INC = "UNSANITIZED_FLOW", "MITIGATED_FLOW", "POTENTIAL_FLOW", "INCONCLUSIVE"
FLASK = "from flask import request\n\n"


# -- value lattice --------------------------------------------------------------------------
def test_join_keeps_a_position_for_quote_free_alternatives() -> None:
    tainted = hole({Label("S:a", frozenset(), None, frozenset())})
    joined = join(tainted, Val(frozenset(), ("0",)))
    assert joined.segs == (joined.labels,) and joined.labels == tainted.labels


def test_join_gives_up_on_shape_when_a_branch_opens_a_quote() -> None:
    tainted = hole({Label("S:a", frozenset(), None, frozenset())})
    assert join(tainted, Val(frozenset(), ("'",))).segs is None
    assert join(CONST, CONST) == CONST


# -- intraprocedural ----------------------------------------------------------------------
def test_direct_concatenation_is_unsanitized_with_its_context() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    q = request.args['q']\n"
        '    cur.execute("SELECT * FROM t WHERE name = \'" + q + "\'")\n'
        "    cur.execute('SELECT * FROM t ORDER BY ' + q)\n"
    )
    flows = analyze({"a.py": code}).flows()
    assert [(f.line, f.status.value, f.context) for f in flows] == [
        (5, U, "quoted_string"),
        (6, U, "identifier"),
    ]


def test_bound_parameters_and_constants_produce_no_flow() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    q = request.args['q']\n"
        "    cur.execute('SELECT * FROM t WHERE name = %s', (q,))\n"
        "    cur.execute('SELECT 1')\n"
    )
    assert analyze({"a.py": code}).flows() == []


def test_sanitizer_effectiveness_depends_on_the_context() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    n = int(request.args['n'])\n"
        "    cur.execute('SELECT * FROM t WHERE id = ' + str(n))\n"
        "    cur.execute('SELECT * FROM t ORDER BY ' + str(n))\n"
    )
    flows = analyze({"a.py": code}).flows()
    assert [(f.line, f.status.value, f.context) for f in flows] == [
        (5, M, "numeric"),
        (6, U, "identifier"),
    ]
    assert flows[0].sanitizers == ("python.cast.number",)


def test_a_sanitizer_on_one_branch_leaves_the_other_path_unsanitized() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    n = request.args['n']\n"
        "    if n.isdigit():\n"
        "        n = int(n)\n"
        "    cur.execute(f'SELECT * FROM t LIMIT {n}')\n"
    )
    assert analyze({"a.py": code}).statuses() == {7: {M, U}}


def test_reassignment_with_a_constant_kills_the_taint() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    q = request.args['q']\n"
        "    q = 'fixed'\n"
        "    cur.execute('SELECT * FROM t WHERE a = ' + q)\n"
    )
    assert analyze({"a.py": code}).flows() == []


def test_loop_accumulation_reaches_a_fixpoint() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    q = 'SELECT * FROM t WHERE 1 = 1'\n"
        "    for key in request.args:\n"
        "        q += ' AND ' + key + ' = 1'\n"
        "    cur.execute(q)\n"
    )
    analysis = analyze({"a.py": code})
    assert analysis.result.converged
    assert analysis.statuses() == {7: {U}}


def test_integer_format_directive_counts_as_a_numeric_sanitizer() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    v = request.args['v']\n"
        "    cur.execute('SELECT * FROM t WHERE id = %d' % v)\n"
        "    cur.execute(\"SELECT * FROM t WHERE name = '%s'\" % v)\n"
    )
    flows = analyze({"a.py": code}).flows()
    assert [(f.line, f.status.value) for f in flows] == [(5, M), (6, U)]
    assert flows[0].sanitizers == ("builtin.integer_format",)


def test_unresolved_calls_propagate_as_an_assumption() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    q = mystery(request.args['q'])\n"
        "    cur.execute('SELECT * FROM t WHERE a = ' + q)\n"
    )
    (flow,) = analyze({"a.py": code}).flows()
    assert flow.status.value == P and flow.assumptions == ("unresolved_call:mystery",)


def test_the_result_of_a_sql_call_is_not_query_text() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    rows = cur.execute('SELECT * FROM t WHERE a = %s', (request.args['a'],))\n"
        "    cur.execute('SELECT * FROM t WHERE b = ' + rows)\n"
    )
    assert analyze({"a.py": code}).flows() == []


def test_sanitizer_value_argument_ignores_the_connection_argument() -> None:
    code = (
        "<?php\n"
        "function f() {\n"
        "    $link = $_GET['db'];\n"
        "    $v = mysqli_real_escape_string($link, 'constant');\n"
        '    mysqli_query($link, "SELECT * FROM t WHERE a = \'" . $v . "\'");\n'
        "    $w = mysqli_real_escape_string($link, $_GET['w']);\n"
        '    mysqli_query($link, "SELECT * FROM t WHERE a = \'" . $w . "\'");\n'
        "}\n"
    )
    flows = analyze({"a.php": code}).flows()
    assert [(f.line, f.status.value) for f in flows] == [(7, M)]


# -- interprocedural ----------------------------------------------------------------------
def test_flow_through_a_callee_in_another_file() -> None:
    files = {
        "views.py": FLASK + "def view(conn):\n    return lookup(conn, request.args['q'])\n",
        "repo.py": (
            "def lookup(conn, name):\n"
            "    cur = conn.cursor()\n"
            '    return cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n'
        ),
    }
    analysis = analyze(files)
    (flow,) = analysis.flows()
    assert (flow.line, flow.status.value, flow.origin) == (3, U, "source")
    kinds = {
        kind
        for _, _, callee, _, r in analysis.resolutions
        if callee == "lookup"
        for kind in [r.kind]
    }
    assert kinds == {"unique"}


def test_sanitizer_in_the_callee_and_in_the_caller_both_count() -> None:
    code = FLASK + (
        "def by_id(cur, v):\n"
        "    return cur.execute('SELECT * FROM t WHERE id = ' + str(int(v)))\n"
        "\n"
        "def by_id_raw(cur, v):\n"
        "    return cur.execute('SELECT * FROM t WHERE id = ' + v)\n"
        "\n"
        "def view(cur):\n"
        "    by_id(cur, request.args['a'])\n"
        "    by_id_raw(cur, str(int(request.args['b'])))\n"
        "    by_id_raw(cur, request.args['c'])\n"
    )
    assert analyze({"a.py": code}).statuses() == {4: {M}, 7: {M, U}}


def test_return_values_carry_taint_back_to_the_caller() -> None:
    code = FLASK + (
        "def term():\n"
        "    return request.args['q']\n"
        "\n"
        "def view(cur):\n"
        "    cur.execute('SELECT * FROM t WHERE a = ' + term())\n"
    )
    assert analyze({"a.py": code}).statuses() == {7: {U}}


def test_methods_resolve_through_self_and_map_arguments_past_the_receiver() -> None:
    code = FLASK + (
        "class Repo:\n"
        "    def find(self, cur, name):\n"
        "        return cur.execute('SELECT * FROM t WHERE n = ' + name)\n"
        "\n"
        "    def view(self, cur):\n"
        "        return self.find(cur, request.args['n'])\n"
    )
    analysis = analyze({"a.py": code})
    assert analysis.statuses() == {5: {U}}
    assert any(r.kind == "same_class" for *_, r in analysis.resolutions)


def test_parameters_of_uncalled_functions_are_reported_as_parameter_flows() -> None:
    code = "def report(cur, table):\n    return cur.execute('SELECT * FROM ' + table)\n"
    (flow,) = analyze({"a.py": code}).flows()
    assert (flow.status.value, flow.origin, flow.context) == (INC, "parameter", "identifier")


def test_a_called_functions_parameter_flows_are_decided_at_its_call_sites() -> None:
    code = (
        "def report(cur, table):\n"
        "    return cur.execute('SELECT * FROM ' + table)\n"
        "\n"
        "def nightly(cur):\n"
        "    return report(cur, 'totals')\n"
    )
    assert analyze({"a.py": code}).flows() == []


def test_mutual_recursion_converges() -> None:
    code = FLASK + (
        "def a(cur, x, n):\n"
        "    if n:\n"
        "        return b(cur, x + '1', n - 1)\n"
        "    return cur.execute('SELECT * FROM t WHERE v = ' + x)\n"
        "\n"
        "def b(cur, x, n):\n"
        "    return a(cur, x, n)\n"
        "\n"
        "def view(cur):\n"
        "    a(cur, request.args['x'], 3)\n"
    )
    analysis = analyze({"a.py": code})
    assert analysis.result.converged
    assert analysis.statuses() == {6: {U}}


def test_a_long_call_chain_is_followed_to_the_sink() -> None:
    chain = "".join(f"def f{i}(cur, x):\n    return f{i + 1}(cur, x)\n\n" for i in range(30))
    code = (
        FLASK
        + chain
        + "def f30(cur, x):\n    return cur.execute('SELECT ' + x)\n\n"
        + "def view(cur):\n    return f0(cur, request.args['x'])\n"
    )
    analysis = analyze({"a.py": code})
    assert analysis.result.converged and analysis.statuses() == {94: {U}}


def test_an_exhausted_summary_budget_is_reported_as_not_converged() -> None:
    code = FLASK + (
        "def a(cur, x, n):\n"
        "    if n:\n"
        "        return b(cur, x + '1', n - 1)\n"
        "    return cur.execute('SELECT * FROM t WHERE v = ' + x)\n"
        "\n"
        "def b(cur, x, n):\n"
        "    return a(cur, x, n)\n"
        "\n"
        "def view(cur):\n"
        "    a(cur, request.args['x'], 3)\n"
    )
    starved = analyze({"a.py": code}, FlowSettings(max_summary_rounds=1))
    assert not starved.result.converged
    assert starved.result.analyses <= len(starved.functions)


def test_label_cap_bounds_the_number_of_flows_per_value() -> None:
    reads = "".join(f"    q = q + request.args['k{i}']\n" for i in range(40))
    code = FLASK + "def view(cur):\n    q = ''\n" + reads + "    cur.execute(q)\n"
    flows = analyze({"a.py": code}, FlowSettings(max_labels_per_value=8)).flows()
    assert 0 < len(flows) <= 8


# -- other languages ----------------------------------------------------------------------
def test_java_string_builder_keeps_the_literal_prefix() -> None:
    code = (
        "class A {\n"
        "  void f(javax.servlet.http.HttpServletRequest request, java.sql.Statement stmt)"
        " throws Exception {\n"
        '    StringBuilder sb = new StringBuilder("SELECT * FROM t WHERE n = \'");\n'
        '    sb.append(request.getParameter("n"));\n'
        "    stmt.executeQuery(sb.toString());\n"
        "  }\n"
        "}\n"
    )
    (flow,) = [f for f in analyze({"A.java": code}).flows() if f.origin == "source"]
    assert (flow.line, flow.status.value, flow.context) == (5, U, "quoted_string")


def test_javascript_callback_request_data_is_a_single_source_path() -> None:
    code = (
        "const pool = require('mysql').createPool({});\n"
        'function find(name) { return pool.query("SELECT * FROM u WHERE n = \'" + name + "\'"); }\n'
        "module.exports = (app) => app.get('/', (req, res) => find(req.query.n));\n"
    )
    flows = analyze({"a.js": code}).flows()
    assert [(f.line, f.status.value, f.origin) for f in flows] == [(2, U, "source")]


def test_csharp_bound_parameter_is_one_source_path_not_also_a_parameter_path() -> None:
    code = (
        "using System.Data.SqlClient;\n"
        "class C : Controller {\n"
        "  SqlConnection conn;\n"
        "  IActionResult Find([FromQuery] string q) {\n"
        '    var cmd = new SqlCommand("SELECT * FROM T WHERE N = \'" + q + "\'", conn);\n'
        "    return null;\n"
        "  }\n"
        "}\n"
    )
    flows = analyze({"C.cs": code}).flows()
    assert [(f.line, f.status.value, f.origin) for f in flows] == [(5, U, "source")]


def test_assumptions_from_different_calls_do_not_multiply_labels() -> None:
    # Before labels held the call *name*, twelve unresolved helpers made twelve labels per value
    # and analysis time grew multiplicatively along call chains.
    branches = "".join(f"    if c == {i}:\n        q = helper{i}(q)\n" for i in range(12))
    code = (
        FLASK
        + "def view(cur, c):\n    q = request.args['q']\n"
        + branches
        + "    cur.execute('SELECT * FROM t WHERE a = ' + q)\n"
    )
    flows = [f for f in analyze({"a.py": code}).flows() if f.origin == "source"]
    assert sorted(f.status.value for f in flows) == [P, U]  # direct, and via some helper
    (potential,) = [f for f in flows if f.status.value == P]
    assert potential.assumptions and potential.assumptions[0].startswith("unresolved_call:helper")


def test_flows_complete_in_a_callee_are_not_copied_into_callers() -> None:
    code = FLASK + (
        "def inner(cur):\n"
        "    return cur.execute('SELECT * FROM t WHERE a = ' + request.args['a'])\n"
        "\n"
        "def outer(cur):\n"
        "    return inner(cur)\n"
    )
    analysis = analyze({"a.py": code})
    outer = next(f for f in analysis.functions.values() if f.name == "outer")
    assert analysis.result.results[outer.id].summary.sinks == {}
    assert analysis.statuses() == {4: {U}}
