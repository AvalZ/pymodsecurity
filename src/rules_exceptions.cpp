#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/actions/action.h>
#include <modsecurity/rules_exceptions.h>
#include <modsecurity/rule.h>
#include <modsecurity/transaction.h>
#include <modsecurity/variable_value.h>

namespace py = pybind11;

using modsecurity::Rule;
using modsecurity::RulesExceptions;
using modsecurity::Transaction;
using modsecurity::VariableValue;

using ActionUpdates = std::vector<std::pair<double, std::shared_ptr<modsecurity::actions::Action>>>;

void init_rules_exceptions(py::module &m)
{
    py::class_<RulesExceptions>(m, "RulesExceptions")
        .def(py::init<>())
        .def("load", &RulesExceptions::load)
        .def("addRange", &RulesExceptions::addRange)
        .def("addNumber", &RulesExceptions::addNumber)
        .def("contains", &RulesExceptions::contains)
        .def("merge", &RulesExceptions::merge)
        .def("loadRemoveRuleByMsg", &RulesExceptions::loadRemoveRuleByMsg)
        .def("loadRemoveRuleByTag", &RulesExceptions::loadRemoveRuleByTag)
        .def_readwrite("m_remove_rule_by_msg", &RulesExceptions::m_remove_rule_by_msg)
        .def_readwrite("m_remove_rule_by_tag", &RulesExceptions::m_remove_rule_by_tag)
        // (rule id, action) pairs
        .def_property_readonly("m_action_pre_update_target_by_id", [](const RulesExceptions &e) {
            return ActionUpdates(e.m_action_pre_update_target_by_id.begin(), e.m_action_pre_update_target_by_id.end());
        })
        .def_property_readonly("m_action_pos_update_target_by_id", [](const RulesExceptions &e) {
            return ActionUpdates(e.m_action_pos_update_target_by_id.begin(), e.m_action_pos_update_target_by_id.end());
        })
        // Not bound: loadUpdateTargetBy{Msg,Tag,Id} and m_variable_update_target_by_{msg,tag,id}
        // need variables::Variable, which the public headers only forward declare.
        // loadUpdateActionById takes ownership of its actions, which Python objects cannot
        // give up. Load SecRuleUpdateTargetBy* and SecRuleUpdateActionById directives instead.
        ;
}