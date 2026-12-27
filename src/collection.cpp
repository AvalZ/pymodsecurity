#include <pybind11/pybind11.h>
#include <modsecurity/modsecurity.h>
#include <modsecurity/variable_value.h>
#include <modsecurity/collection/collection.h>

#include "helpers.h"

namespace py = pybind11;

using modsecurity::collection::Collection;
using modsecurity::VariableValue;

// Collection is abstract. Python code can use the collections that libmodsecurity
// creates, but it cannot subclass Collection: resolveMultiMatches and
// resolveRegularExpression are pure virtual and take a KeyExclusions, a type that
// the public headers only forward declare. They are not bound for the same reason.
void init_collection(py::module& m)
{
    py::module collection_module = m.def_submodule("collection");

    py::class_<Collection>(collection_module, "Collection")
        .def("storeOrUpdateFirst", (bool (Collection::*) (const std::string &, const std::string &)) &Collection::storeOrUpdateFirst)
        .def("storeOrUpdateFirst", (bool (Collection::*) (const std::string &, std::string, const std::string &)) &Collection::storeOrUpdateFirst)
        .def("storeOrUpdateFirst", (bool (Collection::*) (const std::string &, std::string, std::string, const std::string &)) &Collection::storeOrUpdateFirst)
        .def("updateFirst", (bool (Collection::*) (const std::string &, const std::string &)) &Collection::updateFirst)
        .def("updateFirst", (bool (Collection::*) (const std::string &, std::string, const std::string &)) &Collection::updateFirst)
        .def("updateFirst", (bool (Collection::*) (const std::string &, std::string, std::string, const std::string &)) &Collection::updateFirst)
        .def("del", (void (Collection::*) (const std::string &)) &Collection::del)
        .def("del", (void (Collection::*) (const std::string &, std::string)) &Collection::del)
        .def("del", (void (Collection::*) (const std::string &, std::string, std::string)) &Collection::del)
#if MODSECURITY_VERSION_NUM >= 30110100
        .def("setExpiry", (void (Collection::*) (const std::string &, int32_t)) &Collection::setExpiry)
        .def("setExpiry", (void (Collection::*) (const std::string &, std::string, int32_t)) &Collection::setExpiry)
        .def("setExpiry", (void (Collection::*) (const std::string &, std::string, std::string, int32_t)) &Collection::setExpiry)
#endif
        .def("resolveFirst", [](Collection &c, const std::string &var) {
            return optional_payload_str(c.resolveFirst(var));
        })
        .def("resolveFirst", [](Collection &c, const std::string &var, std::string compartment) {
            return optional_payload_str(c.resolveFirst(var, compartment));
        })
        .def("resolveFirst", [](Collection &c, const std::string &var, std::string compartment, std::string compartment2) {
            return optional_payload_str(c.resolveFirst(var, compartment, compartment2));
        })
        .def("resolveSingleMatch", [](Collection &c, const std::string &var) {
            std::vector<const VariableValue *> l;
            c.resolveSingleMatch(var, &l);
            return take_variable_values(l);
        })
        .def("resolveSingleMatch", [](Collection &c, const std::string &var, std::string compartment) {
            std::vector<const VariableValue *> l;
            c.resolveSingleMatch(var, compartment, &l);
            return take_variable_values(l);
        })
        .def("resolveSingleMatch", [](Collection &c, const std::string &var, std::string compartment, std::string compartment2) {
            std::vector<const VariableValue *> l;
            c.resolveSingleMatch(var, compartment, compartment2, &l);
            return take_variable_values(l);
        })
        .def_readwrite("m_name", &Collection::m_name);
}
