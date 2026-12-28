[![Build Status](https://travis-ci.com/pymodsecurity/pymodsecurity.svg?branch=master)](https://travis-ci.com/pymodsecurity/pymodsecurity)
[![PyPI version](https://img.shields.io/pypi/v/pymodsecurity.svg)](https://pypi.org/project/pymodsecurity)
[![conda-forge version](https://img.shields.io/conda/vn/conda-forge/pymodsecurity.svg)](https://anaconda.org/conda-forge/pymodsecurity)
[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/pymodsecurity.svg)](https://pypi.org/project/pymodsecurity)
[![modsecurity version](https://img.shields.io/badge/modsecurity-3.0.10-blue.svg)](https://github.com/SpiderLabs/ModSecurity/releases)

# ModSecurity Python

Python binding for ModSecurity

* Note: This is an alpha version. Crashes are expected. Comments and suggestions are welcome

## Developer Guide

### Dependencies

`libmodsecurity`, `python-dev` or `python3-dev` as well as `cmake`

#### Bindings and ModSecurity Version Reference

| pymodsecurity 	| ModSecurity 	|
|---------------	|-------------	|
| v0.0.1 	| v3.0.2 	|
| v0.0.2 	| v3.0.2 	|
| v0.0.3 	| v3.0.2 	|
| v0.0.4 	| v3.0.3 	|
| v0.0.5 	| v3.0.3 	|
| v0.1.0 	| v3.0.10 to v3.0.19 	|

Please refer to [ModSecurity Releases](https://github.com/SpiderLabs/ModSecurity/releases) and [ModSecurity Installation Guide](https://github.com/SpiderLabs/ModSecurity/wiki)

### Packages

Pymodsecurity is available as an python package, to install it simply run:
```
$ pip install pymodsecurity
```

### Building from source

There are multiple ways to build pymodsecurity from source, you can either compile the module manually with CMake, install using setup.py or build a conda package using the recipe. Below are steps for each way.

#### Installing via setup.py

1 - Clone this repo and update the pybind11 submodule:
```bash
$ git clone --recurse-submodules https://github.com/pymodsecurity/pymodsecurity.git
```

2 - Compile and install the module:
```
$ python setup.py install
```

#### Compiling with CMake

1 - Clone this repo and update the pybind11 submodule:
```bash
$ git clone --recurse-submodules https://github.com/pymodsecurity/pymodsecurity.git
```

2 - Create a build directory:
```bash
$ mkdir build && cd build
```

3 - Run CMake and make:
```bash
$ cmake .. && make
```
4 - Add the shared library to python's path

#### Building and installing with conda

If you're using conda, you can build the package locally using conda-build (you will need to install `conda-build`).

1 - Clone this repo and update the pybind11 submodule:
```bash
$ git clone --recurse-submodules https://github.com/pymodsecurity/pymodsecurity.git
```

2 - Run conda-build:
```
$ conda-build recipe
```

3 - Install the package:
```
$ conda install --use-local pymodsecurity
```

### Examples

Some examples are provided in the `examples/` directory. More are coming soon.

#### Inspecting transactions and rules

`Transaction` exposes the ModSecurity variables and collections, and `RulesSet` exposes the loaded rules and the engine settings. You can run a single rule against a payload:

```python
import ModSecurity

modsec = ModSecurity.ModSecurity()
rules = ModSecurity.RulesSet()
rules.load("""
SecRuleEngine On
SecRule ARGS "@rx <script" "id:1,phase:2,deny,t:none,t:urlDecodeUni,t:lowercase"
""")
transaction = ModSecurity.Transaction(modsec, rules)
transaction.processURI("/?q=%3CScript", "GET", "1.1")

print([(v.getKey(), v.getValue()) for v in transaction.m_variableArgs.resolve()])
print(transaction.m_collections.m_tx_collection.resolveFirst("score"))  # None: not set

for phase in rules.m_rulesSetPhases:
    for rule in phase:
        if isinstance(rule, ModSecurity.RuleWithOperator):
            value, path = rule.executeTransformations(transaction, "%3CSCRIPT")[-1]
            print(rule.m_ruleId, value, path, rule.executeOperatorAt(transaction, "ARGS:q", value))
```

* `resolve*` methods return a list instead of filling a vector.
* Variable values are `str`. Bytes that are not valid UTF-8 become surrogates: use `value.encode("utf-8", "surrogateescape")` to get the original bytes. Bodies and transformation results are `bytes`.
* With ModSecurity 3.0.14 or later, `RuleMessage` reads the rule and transaction data (`m_id`, `m_ruleId`, ...) from the original objects, so these attributes are read-only. `Transaction.m_id`, `m_rules`, `m_rulesMessages`, `m_timeStamp` and `m_creationTimeStamp` are read-only too.
* Keep the `RulesSet` alive while you use `RuleMessage.m_rule`.

Some members are not available because the public ModSecurity headers only declare their types: `Transaction.m_xml`, `m_json` and `m_multipartPartTmpFiles`, everything that takes `KeyExclusions`, `Utils::Regex`, `Operator` or `Variable`, and the rule constructors.
`ModSecurity.processContentOffset` is not available either, because it reads freed memory inside libmodsecurity 3.0.10 to 3.0.12.

#### Real world examples

[django middleware](https://github.com/pymodsecurity/django-pymodsecurity)
