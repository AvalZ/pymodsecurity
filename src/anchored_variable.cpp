#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/modsecurity.h>
#include <modsecurity/transaction.h>
#include <modsecurity/anchored_variable.h>

#include "helpers.h"

namespace py = pybind11;

using modsecurity::AnchoredVariable;
using modsecurity::Transaction;
using modsecurity::VariableValue;

void init_anchored_variable(py::module &m)
{
    py::class_<AnchoredVariable>(m, "AnchoredVariable")
        .def(py::init<Transaction *, std::string>())
        .def("unset", &AnchoredVariable::unset)
        .def("set", (void (AnchoredVariable::*) (const std::string &, size_t)) &AnchoredVariable::set)
        .def("set", (void (AnchoredVariable::*) (const std::string &, size_t, size_t)) &AnchoredVariable::set)
#if MODSECURITY_VERSION_NUM < 30130100
        .def("append", (void (AnchoredVariable::*) (const std::string &, size_t, bool)) &AnchoredVariable::append)
        .def("append", (void (AnchoredVariable::*) (const std::string &, size_t, bool, int)) &AnchoredVariable::append)
#endif
        .def("evaluate", [](AnchoredVariable &v) { return payload_str(*v.evaluate()); })
        // This is evaluate(std::vector<const VariableValue *> *) in C++. The name matches
        // AnchoredSetVariable.resolve, because evaluate() already returns the plain value.
        .def("resolve", [](AnchoredVariable &v) {
            std::vector<const VariableValue *> l;
            v.evaluate(&l);
            return take_variable_values(l);
        })
        .def("resolveFirst", [](AnchoredVariable &v) {
            return optional_payload_str(v.resolveFirst());
        })
        .def_readwrite("m_transaction", &AnchoredVariable::m_transaction)
        .def_readwrite("m_offset", &AnchoredVariable::m_offset)
        .def_readwrite("m_name", &AnchoredVariable::m_name)
        .def_property("m_value",
            [](const AnchoredVariable &v) { return payload_str(v.m_value); },
            [](AnchoredVariable &v, const std::string &value) { v.m_value = value; });
}
