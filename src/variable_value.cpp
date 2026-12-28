#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/variable_value.h>
#include <modsecurity/variable_origin.h>
#include <memory>

#include "compat.h"

namespace py = pybind11;

using modsecurity::VariableValue;
using modsecurity::VariableOrigin;

static const VariableOrigin &origin_ref(const VariableOrigin &origin) { return origin; }
static const VariableOrigin &origin_ref(const std::unique_ptr<VariableOrigin> &origin) { return *origin; }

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
        // Both copy the origins, because VariableValue owns them
        .def("addOrigin", [](VariableValue &v, const VariableOrigin &origin) {
#if MODSECURITY_VERSION_NUM >= 30130100
            v.addOrigin(origin);
#else
            v.addOrigin(std::unique_ptr<VariableOrigin>(new VariableOrigin(origin)));
#endif
        })
        .def("getOrigin", [](const VariableValue &v) {
            std::vector<VariableOrigin> origins;
            for (const auto &origin : v.getOrigin()) {
                origins.push_back(origin_ref(origin));
            }
            return origins;
        })
        ;
}
