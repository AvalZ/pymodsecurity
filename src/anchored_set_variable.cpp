#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/transaction.h>
#include <modsecurity/variable_value.h>
#include <modsecurity/anchored_set_variable.h>
#include <modsecurity/anchored_set_variable_translation_proxy.h>

#include "helpers.h"

namespace py = pybind11;

using modsecurity::AnchoredSetVariable;
using modsecurity::AnchoredSetVariableTranslationProxy;
using modsecurity::VariableValue;
using modsecurity::Transaction;

void init_anchored_set_variable(py::module &m)
{
    py::class_<AnchoredSetVariable>(m, "AnchoredSetVariable")
        .def(py::init<Transaction *, std::string>())
        .def("unset", &AnchoredSetVariable::unset)
        .def("set", (void (AnchoredSetVariable::*) (const std::string &, const std::string &, size_t)) &AnchoredSetVariable::set)
        .def("set", (void (AnchoredSetVariable::*) (const std::string &, const std::string &, size_t, size_t)) &AnchoredSetVariable::set)
        // Not bound: setCopy is declared but libmodsecurity does not define it, and
        // resolveRegularExpression needs Utils::Regex, which is not in the public headers.
        .def("resolve", [](AnchoredSetVariable &v) {
            std::vector<const VariableValue *> l;
            v.resolve(&l);
            return take_variable_values(l);
        })
        .def("resolve", [](AnchoredSetVariable &v, const std::string &key) {
            std::vector<const VariableValue *> l;
            v.resolve(key, &l);
            return take_variable_values(l);
        })
        .def("resolveFirst", [](AnchoredSetVariable &v, const std::string &key) {
            return optional_payload_str(v.resolveFirst(key));
        })
        .def("__len__", [](const AnchoredSetVariable &v) { return v.size(); })
        .def_readwrite("m_transaction", &AnchoredSetVariable::m_transaction)
        .def_readwrite("m_name", &AnchoredSetVariable::m_name);

    py::class_<AnchoredSetVariableTranslationProxy>(m, "AnchoredSetVariableTranslationProxy")
        .def("resolve", [](AnchoredSetVariableTranslationProxy &v) {
            std::vector<const VariableValue *> l;
            v.resolve(&l);
            return take_variable_values(l);
        })
        .def("resolve", [](AnchoredSetVariableTranslationProxy &v, const std::string &key) {
            std::vector<const VariableValue *> l;
            v.resolve(key, &l);
            return take_variable_values(l);
        })
        .def("resolveFirst", [](AnchoredSetVariableTranslationProxy &v, const std::string &key) {
            return optional_payload_str(v.resolveFirst(key));
        })
        .def_readonly("m_name", &AnchoredSetVariableTranslationProxy::m_name);
}
