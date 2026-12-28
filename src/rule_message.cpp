#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/rule_message.h>
#include <modsecurity/rule.h>
#include <modsecurity/rule_with_actions.h>
#include <modsecurity/transaction.h>

#include "compat.h"

namespace py = pybind11;

using modsecurity::Rule;
using modsecurity::RuleWithActions;
using modsecurity::RuleMessage;
using modsecurity::Transaction;

void init_rule_message(py::module &m)
{
    // libmodsecurity takes std::shared_ptr<RuleMessage> arguments
    py::class_<RuleMessage, std::shared_ptr<RuleMessage>> ruleMessage(m, "RuleMessage");
    ruleMessage
        .def(py::init([](RuleWithActions &rule, Transaction &transaction) {
            return make_message(rule, transaction);
        }), py::arg("rule"), py::arg("transaction"), py::keep_alive<1, 2>(), py::keep_alive<1, 3>())
#if MODSEC_REFERENCE_API
        .def("clean", [](RuleMessage &rm) { rm.reset(false); })
#else
        .def("clean", &RuleMessage::clean)
#endif
        .def("log", [](RuleMessage &rm) { return rm.log(); })
        .def("log", [](RuleMessage &rm, int props) { return rm.log(props); })
        .def("log", [](RuleMessage &rm, int props, int code) { return rm.log(props, code); })
        .def("errorLog", &RuleMessage::errorLog)
        // The static log() overloads: Python cannot have a static and an instance
        // method with the same name.
        .def_static("slog", [](const RuleMessage &rm, int props, int code) {
            return RuleMessage::log(message_ref(rm), props, code);
        }, py::arg("ruleMessage"), py::arg("props") = 0, py::arg("code") = -1)
        .def_static("_details", [](const RuleMessage &rm) { return RuleMessage::_details(message_ref(rm)); })
        .def_static("_errorLogTail", [](const RuleMessage &rm) { return RuleMessage::_errorLogTail(message_ref(rm)); })

        .def_property("m_data", [](const RuleMessage& rm) {
          return py::bytes(rm.m_data);
        }, [](RuleMessage& rm, const std::string m_data) {
          rm.m_data = m_data;
        }, py::return_value_policy::copy)

        .def_readwrite("m_isDisruptive", &RuleMessage::m_isDisruptive)

        .def_property("m_match", [](const RuleMessage& rm) {
          return py::bytes(rm.m_match);
        }, [](RuleMessage& rm, const std::string m_match) {
          rm.m_match = m_match;
        }, py::return_value_policy::copy)

        .def_readwrite("m_message", &RuleMessage::m_message)
        .def_readwrite("m_noAuditLog", &RuleMessage::m_noAuditLog)
        .def_readwrite("m_reference", &RuleMessage::m_reference)
        .def_readwrite("m_saveMessage", &RuleMessage::m_saveMessage)
        .def_readwrite("m_severity", &RuleMessage::m_severity)
        .def_readwrite("m_tags", &RuleMessage::m_tags)
        ;

#if MODSEC_REFERENCE_API
    // A message now refers to its rule and transaction instead of copying these values
    ruleMessage
        .def_property_readonly("m_rule", [](const RuleMessage &rm) {
            return const_cast<RuleWithActions *>(&rm.m_rule);
        }, py::return_value_policy::reference_internal)
        .def_property_readonly("m_accuracy", [](const RuleMessage &rm) { return rm.m_rule.m_accuracy; })
        .def_property_readonly("m_maturity", [](const RuleMessage &rm) { return rm.m_rule.m_maturity; })
        .def_property_readonly("m_phase", &RuleMessage::getPhase)
        .def_property_readonly("m_rev", [](const RuleMessage &rm) { return rm.m_rule.m_rev; })
        .def_property_readonly("m_ruleId", [](const RuleMessage &rm) { return rm.m_rule.m_ruleId; })
        .def_property_readonly("m_ruleLine", [](const RuleMessage &rm) { return rm.m_rule.getLineNumber(); })
        .def_property_readonly("m_ver", [](const RuleMessage &rm) { return rm.m_rule.m_ver; })
        .def_property_readonly("m_ruleFile", [](const RuleMessage &rm) {
            return payload_str(rm.m_rule.getFileName());
        })
        .def_property_readonly("m_id", [](const RuleMessage &rm) {
            return payload_str(rm.m_transaction.m_id);
        })
        .def_property_readonly("m_clientIpAddress", [](const RuleMessage &rm) {
            return payload_str(rm.m_transaction.m_clientIpAddress);
        })
        .def_property_readonly("m_serverIpAddress", [](const RuleMessage &rm) {
            return payload_str(rm.m_transaction.m_serverIpAddress);
        })
        .def_property_readonly("m_uriNoQueryStringDecoded", [](const RuleMessage &rm) {
            return payload_str(rm.m_transaction.m_uri_no_query_string_decoded);
        });
#else
    ruleMessage
        .def_readonly("m_rule", &RuleMessage::m_rule)
        .def_readwrite("m_accuracy", &RuleMessage::m_accuracy)
        .def_readwrite("m_maturity", &RuleMessage::m_maturity)
        .def_readwrite("m_phase", &RuleMessage::m_phase)
        .def_readwrite("m_rev", &RuleMessage::m_rev)
        .def_readwrite("m_ruleId", &RuleMessage::m_ruleId)
        .def_readwrite("m_ruleLine", &RuleMessage::m_ruleLine)
        .def_readwrite("m_ver", &RuleMessage::m_ver);
    def_string(ruleMessage, "m_clientIpAddress", &RuleMessage::m_clientIpAddress);
    def_string(ruleMessage, "m_id", &RuleMessage::m_id);
    def_string(ruleMessage, "m_ruleFile", &RuleMessage::m_ruleFile);
    def_string(ruleMessage, "m_serverIpAddress", &RuleMessage::m_serverIpAddress);
    def_string(ruleMessage, "m_uriNoQueryStringDecoded", &RuleMessage::m_uriNoQueryStringDecoded);
#endif

    py::enum_<RuleMessage::LogMessageInfo>(ruleMessage, "LogMessageInfo", py::arithmetic())
        .value("ErrorLogTailLogMessageInfo", RuleMessage::LogMessageInfo::ErrorLogTailLogMessageInfo)
        .value("ClientLogMessageInfo", RuleMessage::LogMessageInfo::ClientLogMessageInfo)
        .export_values();
}
