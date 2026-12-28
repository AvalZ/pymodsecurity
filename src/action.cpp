#include <pybind11/pybind11.h>
#include <modsecurity/actions/action.h>
#include <modsecurity/rule_message.h>

#include "compat.h"


namespace py = pybind11;
using modsecurity::actions::Action;
using modsecurity::Rule;
using modsecurity::RuleWithActions;
using modsecurity::Transaction;
using modsecurity::RuleMessage;

using ActionKind = decltype(Action::action_kind);

class pyAction : public Action {
    public:
    using Action::Action;

#if MODSECURITY_VERSION_NUM < 30130100
    std::string evaluate(const std::string &exp, Transaction *transaction) override {
        PYBIND11_OVERLOAD(std::string, Action, evaluate, exp, transaction);
    }
#endif
    bool evaluate(RuleWithActions *rule, Transaction *transaction) override {
        PYBIND11_OVERLOAD(bool, Action, evaluate, rule, transaction);
    }
    bool evaluate(RuleWithActions *rule, Transaction *transaction, MessageArg ruleMessage) override {
#if MODSEC_REFERENCE_API
        // Pass a pointer, because pybind11 copies references
        PYBIND11_OVERLOAD_INT(bool, Action, "evaluate", rule, transaction, &ruleMessage);
        return Action::evaluate(rule, transaction, ruleMessage);
#else
        PYBIND11_OVERLOAD(bool, Action, evaluate, rule, transaction, ruleMessage);
#endif
    }
    bool init(std::string *error) override {
        PYBIND11_OVERLOAD(bool, Action, init, error);
    }
    bool isDisruptive() override {
        PYBIND11_OVERLOAD(bool, Action, isDisruptive);
    }
};

void init_action(py::module &m)
{
    py::module actions_module = m.def_submodule("actions");

    py::class_<Action, pyAction, std::shared_ptr<Action>> action(actions_module, "Action");
    action.def(py::init<const std::string&>())
        // Kind is a scoped enum since 3.0.14: keep using int in Python
        .def(py::init([](const std::string &action, int kind) {
            return new pyAction(action, static_cast<ActionKind>(kind));
        }))
        .def("evaluate", (bool (Action::*) (RuleWithActions*, Transaction*)) &Action::evaluate)
        .def("evaluate", [](Action &action, RuleWithActions *rule, Transaction *transaction, std::shared_ptr<RuleMessage> ruleMessage) {
            return action.evaluate(rule, transaction, message_arg(ruleMessage));
        }, py::arg("rule"), py::arg("transaction"), py::arg("ruleMessage").none(false))
        .def("init", &Action::init)
        .def("isDisruptive", &Action::isDisruptive)
        .def("set_name_and_payload", &Action::set_name_and_payload)
        /* Removed in v3.0.10
        .def("refCountDecreaseAndCheck", &Action::refCountDecreaseAndCheck)
        .def("refCountIncrease", &Action::refCountIncrease)
        */
        .def_readwrite("m_isNone", &Action::m_isNone)
        .def_readwrite("temporaryAction", &Action::temporaryAction)
        .def_property("action_kind", [](const Action &action) {
            return static_cast<int>(action.action_kind);
        }, [](Action &action, int kind) {
            action.action_kind = static_cast<ActionKind>(kind);
        })
        .def_readwrite("m_parser_payload", &Action::m_parser_payload)
        ;
    def_string(action, "m_name", &Action::m_name);
    
    py::enum_<Action::Kind>(action, "Kind")
        .value("ConfigurationKind", Action::Kind::ConfigurationKind)
        .value("RunTimeBeforeMatchAttemptKind", Action::Kind::RunTimeBeforeMatchAttemptKind)
        .value("RunTimeOnlyIfMatchKind", Action::Kind::RunTimeOnlyIfMatchKind)
        .export_values();
}
