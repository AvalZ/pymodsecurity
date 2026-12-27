#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/rule_message.h>
#include <modsecurity/rule.h>
#include <modsecurity/rule_with_actions.h>
#include <modsecurity/transaction.h>

#include "helpers.h"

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
        .def(py::init<RuleWithActions *, Transaction *>(),
            py::arg("rule").none(false), py::arg("transaction").none(false),
            py::keep_alive<1, 2>())
        .def("clean", &RuleMessage::clean)
        .def("log", (std::string (RuleMessage::*) ()) &RuleMessage::log)
        .def("log", (std::string (RuleMessage::*) (int)) &RuleMessage::log)
        .def("log", (std::string (RuleMessage::*) (int, int)) &RuleMessage::log)
        .def("errorLog", &RuleMessage::errorLog)
        // The static log() overloads: Python cannot have a static and an instance
        // method with the same name.
        .def_static("slog", [](const RuleMessage &rm, int props, int code) {
            return RuleMessage::log(&rm, props, code);
        }, py::arg("ruleMessage"), py::arg("props") = 0, py::arg("code") = -1)
        .def_static("_details", (std::string (*) (const RuleMessage *)) &RuleMessage::_details)
        .def_static("_errorLogTail", (std::string (*) (const RuleMessage *)) &RuleMessage::_errorLogTail)
        .def_readwrite("m_accuracy", &RuleMessage::m_accuracy)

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

        .def_readwrite("m_maturity", &RuleMessage::m_maturity)
        .def_readwrite("m_message", &RuleMessage::m_message)
        .def_readwrite("m_noAuditLog", &RuleMessage::m_noAuditLog)
        .def_readwrite("m_phase", &RuleMessage::m_phase)
        .def_readwrite("m_reference", &RuleMessage::m_reference)
        .def_readwrite("m_rev", &RuleMessage::m_rev)
        .def_readonly("m_rule", &RuleMessage::m_rule)
        .def_readwrite("m_ruleId", &RuleMessage::m_ruleId)
        .def_readwrite("m_ruleLine", &RuleMessage::m_ruleLine)
        .def_readwrite("m_saveMessage", &RuleMessage::m_saveMessage)
        .def_readwrite("m_severity", &RuleMessage::m_severity)
        .def_readwrite("m_ver", &RuleMessage::m_ver)
        .def_readwrite("m_tags", &RuleMessage::m_tags)
        ;
    def_shared_string(ruleMessage, "m_clientIpAddress", &RuleMessage::m_clientIpAddress);
    def_shared_string(ruleMessage, "m_id", &RuleMessage::m_id);
    def_shared_string(ruleMessage, "m_ruleFile", &RuleMessage::m_ruleFile);
    def_shared_string(ruleMessage, "m_serverIpAddress", &RuleMessage::m_serverIpAddress);
    def_shared_string(ruleMessage, "m_uriNoQueryStringDecoded", &RuleMessage::m_uriNoQueryStringDecoded);

    py::enum_<RuleMessage::LogMessageInfo>(ruleMessage, "LogMessageInfo", py::arithmetic())
        .value("ErrorLogTailLogMessageInfo", RuleMessage::LogMessageInfo::ErrorLogTailLogMessageInfo)
        .value("ClientLogMessageInfo", RuleMessage::LogMessageInfo::ClientLogMessageInfo)
        .export_values();
}
