#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/rules.h>
#include <modsecurity/rules_set_phases.h>

namespace py = pybind11;

using modsecurity::Rule;
using modsecurity::Rules;
using modsecurity::RulesSetPhases;

// Rules::at and RulesSetPhases::at do not check the index
static int checked_index(int index, int size)
{
    if (index < 0) {
        index += size;
    }
    if (index < 0 || index >= size) {
        throw py::index_error("index out of range");
    }
    return index;
}

static std::shared_ptr<Rule> rule_at(const Rules &rules, int index)
{
    return rules.at(checked_index(index, (int) rules.size()));
}

static Rules *phase_at(RulesSetPhases &phases, int index)
{
    return phases.at(checked_index(index, modsecurity::Phases::NUMBER_OF_PHASES));
}

void init_rules(py::module &m)
{
    py::class_<Rules>(m, "Rules")
        .def("dump", &Rules::dump)
        .def("size", &Rules::size)
        .def("at", &rule_at)
        .def("__len__", &Rules::size)
        .def("__getitem__", &rule_at)
        .def_readonly("m_rules", &Rules::m_rules);

    py::class_<RulesSetPhases>(m, "RulesSetPhases")
        .def("dump", &RulesSetPhases::dump)
        .def("at", &phase_at, py::return_value_policy::reference_internal)
        .def("__len__", [](const RulesSetPhases &) { return (int) modsecurity::Phases::NUMBER_OF_PHASES; })
        .def("__getitem__", &phase_at, py::return_value_policy::reference_internal);
}
