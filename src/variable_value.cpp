#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/variable_value.h>
#include <modsecurity/variable_origin.h>
#include <memory>

#include "helpers.h"

namespace py = pybind11;

using modsecurity::VariableValue;
using modsecurity::VariableOrigin;

void init_variable_value(py::module &m)
{
    py::class_<VariableValue>(m, "VariableValue")
        .def(py::init<const std::string *, const std::string *>())
        .def(py::init<const std::string *, const std::string *, const std::string *>())
        .def(py::init<const VariableValue *>())
        .def("getKey", [](const VariableValue &v) { return payload_str(v.getKey()); })
        .def("getKeyWithCollection", [](const VariableValue &v) { return payload_str(v.getKeyWithCollection()); })
        .def("getCollection", &VariableValue::getCollection)
        .def("getValue", [](const VariableValue &v) { return payload_str(v.getValue()); })
        .def("setValue", &VariableValue::setValue)
        // Both copy the origins, because VariableValue owns them through std::unique_ptr
        .def("addOrigin", [](VariableValue &v, const VariableOrigin &origin) {
            v.addOrigin(std::unique_ptr<VariableOrigin>(new VariableOrigin(origin)));
        })
        .def("getOrigin", [](const VariableValue &v) {
            std::vector<VariableOrigin> origins;
            for (const auto &origin : v.getOrigin()) {
                origins.push_back(*origin);
            }
            return origins;
        })
        ;
}