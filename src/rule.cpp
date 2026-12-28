#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/actions/action.h>
#include <modsecurity/rule.h>
#include <modsecurity/rule_marker.h>
#include <modsecurity/rule_message.h>
#include <modsecurity/rule_unconditional.h>
#include <modsecurity/rule_with_actions.h>
#include <modsecurity/rule_with_operator.h>
#include <modsecurity/rules_set.h>
#include <modsecurity/transaction.h>

#include "compat.h"

namespace py = pybind11;

using modsecurity::Rule;
using modsecurity::RuleMarker;
using modsecurity::RuleMessage;
using modsecurity::RuleUnconditional;
using modsecurity::RuleWithActions;
using modsecurity::RuleWithOperator;
using modsecurity::Transaction;
using modsecurity::TransformationResults;

static const std::string &transformed_value(const std::string &value) { return value; }
static const std::string &transformed_value(const std::shared_ptr<std::string> &value) { return *value; }

// No rule class has a constructor in Python: Rule is abstract, and the others need
// operators, variables or transformations, which are not in the public headers.
// Load rules with RulesSet and read them from RulesSet.m_rulesSetPhases.
void init_rule(py::module &m)
{
    py::class_<Rule, std::shared_ptr<Rule>>(m, "Rule")
        .def("evaluate", [](Rule &rule, Transaction &transaction) {
            return rule.evaluate(&transaction);
        })
        .def("evaluate", [](Rule &rule, Transaction &transaction, std::shared_ptr<RuleMessage> ruleMessage) {
            return rule.evaluate(&transaction, message_arg(ruleMessage));
        }, py::arg("transaction"), py::arg("ruleMessage").none(false))
        .def("getFileName", [](const Rule &rule) {
            return optional_payload_str(rule.getFileName());
        })
        .def("getLineNumber", &Rule::getLineNumber)
        .def("getPhase", &Rule::getPhase)
        .def("setPhase", [](Rule &rule, int phase) {
            // libmodsecurity uses the phase as an array index
            if (phase < 0 || phase >= modsecurity::Phases::NUMBER_OF_PHASES) {
                throw py::value_error("phase out of range");
            }
            rule.setPhase(phase);
        })
        .def("getReference", &Rule::getReference)
        .def("isMarker", &Rule::isMarker);

    py::class_<RuleMarker, Rule, std::shared_ptr<RuleMarker>>(m, "RuleMarker")
        // 3.0.14 to 3.0.18 do not give access to the name
#if MODSECURITY_VERSION_NUM < 30140100 || MODSECURITY_VERSION_NUM >= 30190100
        .def("getName", [](RuleMarker &rule) {
            return optional_payload_str(rule.getName());
        })
#endif
        ;

    py::class_<RuleWithActions, Rule, std::shared_ptr<RuleWithActions>>(m, "RuleWithActions")
        // Returns a (value, path) pair for each result. There is more than one
        // only when the rule uses multiMatch.
        .def("executeTransformations", [](RuleWithActions &rule, Transaction &transaction, const std::string &value) {
            TransformationResults results;
            rule.executeTransformations(&transaction, value, results);
            py::list l;
            for (const auto &result : results) {
                l.append(py::make_tuple(py::bytes(transformed_value(result.first)), payload_str(*result.second)));
            }
            return l;
        }, py::arg("transaction"), py::arg("value"))
        .def("getActionsByName", &RuleWithActions::getActionsByName,
            py::arg("name"), py::arg("transaction").none(false),
            py::return_value_policy::reference_internal)
        .def("containsTag", &RuleWithActions::containsTag,
            py::arg("name"), py::arg("transaction").none(false))
        .def("containsMsg", &RuleWithActions::containsMsg,
            py::arg("name"), py::arg("transaction").none(false))
        .def("isChained", &RuleWithActions::isChained)
        .def("hasCaptureAction", &RuleWithActions::hasCaptureAction)
        .def("hasDisruptiveAction", &RuleWithActions::hasDisruptiveAction)
        .def("hasBlockAction", &RuleWithActions::hasBlockAction)
        .def("hasMultimatch", &RuleWithActions::hasMultimatch)
        .def("hasLogData", &RuleWithActions::hasLogData)
        .def("hasMsg", &RuleWithActions::hasMsg)
        .def("hasSeverity", &RuleWithActions::hasSeverity)
        // The next three dereference a null pointer when the action is missing
        .def("logData", [](RuleWithActions &rule, Transaction &transaction) -> py::object {
            if (!rule.hasLogData()) {
                return py::none();
            }
            return payload_str(rule.logData(&transaction));
        })
        .def("msg", [](RuleWithActions &rule, Transaction &transaction) -> py::object {
            if (!rule.hasMsg()) {
                return py::none();
            }
            return payload_str(rule.msg(&transaction));
        })
        .def("severity", [](const RuleWithActions &rule) -> py::object {
            if (!rule.hasSeverity()) {
                return py::none();
            }
            return py::int_(rule.severity());
        })
        .def_readonly("m_rev", &RuleWithActions::m_rev)
        .def_readonly("m_ver", &RuleWithActions::m_ver)
        .def_readonly("m_accuracy", &RuleWithActions::m_accuracy)
        .def_readonly("m_maturity", &RuleWithActions::m_maturity)
        .def_readonly("m_ruleId", &RuleWithActions::m_ruleId)
        .def_readonly("m_chainedRuleChild", &RuleWithActions::m_chainedRuleChild)
        .def_readonly("m_chainedRuleParent", &RuleWithActions::m_chainedRuleParent);

    py::class_<RuleUnconditional, RuleWithActions, std::shared_ptr<RuleUnconditional>>(m, "RuleUnconditional");

    // getVariablesExceptions and getFinalVars are not bound: they need Variables,
    // which the public headers only forward declare.
    py::class_<RuleWithOperator, RuleWithActions, std::shared_ptr<RuleWithOperator>>(m, "RuleWithOperator")
        .def("getOperatorName", &RuleWithOperator::getOperatorName)
        .def("executeOperatorAt", [](RuleWithOperator &rule, Transaction &transaction, const std::string &key,
                const std::string &value, std::shared_ptr<RuleMessage> ruleMessage) {
            if (!ruleMessage) {
                ruleMessage = make_message(rule, transaction);
            }
            return rule.executeOperatorAt(&transaction, key, value, message_arg(ruleMessage));
        }, py::arg("transaction"), py::arg("key"), py::arg("value"), py::arg("ruleMessage") = py::none())
        .def_static("updateMatchedVars", &RuleWithOperator::updateMatchedVars,
            py::arg("transaction").none(false), py::arg("key"), py::arg("value"))
#if MODSEC_CONFIG_VALUE_API
        .def_static("cleanMatchedVars", &modsecurity::RulesSet::cleanMatchedVars,
#else
        .def_static("cleanMatchedVars", &RuleWithOperator::cleanMatchedVars,
#endif
            py::arg("transaction").none(false));
}
