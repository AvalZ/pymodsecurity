#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <modsecurity/rules_set_properties.h>
#include <modsecurity/rule.h>
#include <modsecurity/transaction.h>
#include <modsecurity/debug_log.h>
#include <modsecurity/actions/action.h>

#include "compat.h"

namespace py = pybind11;

using modsecurity::ConfigInt;
using modsecurity::RulesSetProperties;
using modsecurity::actions::Action;
using modsecurity::ConfigString;
using modsecurity::ConfigSet;
using modsecurity::UnicodeMapHolder;
using modsecurity::ConfigUnicodeMap;

static const int UNICODE_MAP_SIZE = 65536;

// UnicodeMapHolder does not check the index
static int unicode_map_at(const UnicodeMapHolder &holder, int index)
{
    if (index < 0 || index >= UNICODE_MAP_SIZE) {
        throw py::index_error("index out of range");
    }
    return holder.at(index);
}

template <typename Config>
static void def_config_value(py::module &m, const char *name)
{
    py::class_<Config>(m, name)
        .def(py::init<>())
        .def_readwrite("m_set", &Config::m_set)
        .def_readwrite("m_value", &Config::m_value)
        .def("merge", [](Config &self, Config &from) { self.merge(&from); }, py::arg("from"));
}

void init_rules_properties(py::module &m)
{
    def_config_value<ConfigInt>(m, "ConfigInt");
#if MODSEC_CONFIG_VALUE_API
    def_config_value<modsecurity::ConfigUnsignedInt>(m, "ConfigUnsignedInt");
    def_config_value<modsecurity::ConfigUnsignedLong>(m, "ConfigUnsignedLong");
#else
    def_config_value<modsecurity::ConfigDouble>(m, "ConfigDouble");
#endif
#if MODSECURITY_VERSION_NUM >= 30180100
    def_config_value<modsecurity::ConfigOctalInt>(m, "ConfigOctalInt");
#endif

    py::class_<ConfigString>(m, "ConfigString")
        .def(py::init<>())
        .def_readwrite("m_set", &ConfigString::m_set)
        .def_readwrite("m_value", &ConfigString::m_value)
        .def("merge", &ConfigString::merge, py::arg("from").none(false));

    py::class_<ConfigSet>(m, "ConfigSet")
        .def(py::init<>())
        .def_readwrite("m_set", &ConfigSet::m_set)
        .def_readwrite("m_clear", &ConfigSet::m_clear)
        .def_readwrite("m_value", &ConfigSet::m_value);
    
    py::class_<UnicodeMapHolder, std::shared_ptr<UnicodeMapHolder>>(m, "UnicodeMapHolder")
        .def(py::init<>())
        .def("at", &unicode_map_at)
        .def("change", [](UnicodeMapHolder &holder, int index, int value) {
            unicode_map_at(holder, index);
            holder.change(index, value);
        })
        .def("__len__", [](const UnicodeMapHolder &) { return UNICODE_MAP_SIZE; })
        .def("__getitem__", &unicode_map_at);

    py::class_<ConfigUnicodeMap>(m, "ConfigUnicodeMap")
        .def(py::init<>())
        .def_readwrite("m_set", &ConfigUnicodeMap::m_set)
        .def_readwrite("m_unicodeCodePage", &ConfigUnicodeMap::m_unicodeCodePage)
        .def_readwrite("m_unicodeMapTable", &ConfigUnicodeMap::m_unicodeMapTable)
        .def_static("loadConfig", [](const std::string &file, double codePage, RulesSetProperties &rules) {
            std::string error;
            ConfigUnicodeMap::loadConfig(file, codePage, &rules, &error);
            if (!error.empty()) {
                throw std::runtime_error(error);
            }
        }, py::arg("file"), py::arg("codePage"), py::arg("rules"))
        .def("merge", &ConfigUnicodeMap::merge, py::arg("from").none(false));

    py::class_<RulesSetProperties> rulesProperties(m, "RulesSetProperties");

    // The constructor that takes a DebugLog is not bound: it deletes the DebugLog,
    // which Python would delete too.
    rulesProperties.def(py::init<>())
        .def_static("ruleEngineStateString", &RulesSetProperties::ruleEngineStateString)
        .def_static("configBooleanString", &RulesSetProperties::configBooleanString)
        .def_static("mergeProperties", [](RulesSetProperties &from, RulesSetProperties &to) {
            std::ostringstream err;
            int result = RulesSetProperties::mergeProperties(&from, &to, &err);
            if (result < 0) {
                throw std::runtime_error(err.str());
            }
            return result;
        }, py::arg("from"), py::arg("to"))
        // RulesSetProperties deletes both logs, so they can be changed but not replaced
        .def_readonly("m_auditLog", &RulesSetProperties::m_auditLog)
        .def_readwrite("m_requestBodyLimitAction", &RulesSetProperties::m_requestBodyLimitAction)
        .def_readwrite("m_responseBodyLimitAction", &RulesSetProperties::m_responseBodyLimitAction)
        .def_readwrite("m_secRequestBodyAccess", &RulesSetProperties::m_secRequestBodyAccess)
        .def_readwrite("m_secResponseBodyAccess", &RulesSetProperties::m_secResponseBodyAccess)
        .def_readwrite("m_secXMLExternalEntity", &RulesSetProperties::m_secXMLExternalEntity)
        .def_readwrite("m_tmpSaveUploadedFiles", &RulesSetProperties::m_tmpSaveUploadedFiles)
        .def_readwrite("m_uploadKeepFiles", &RulesSetProperties::m_uploadKeepFiles)
        .def_readwrite("m_argumentsLimit", &RulesSetProperties::m_argumentsLimit)
        .def_readwrite("m_requestBodyJsonDepthLimit", &RulesSetProperties::m_requestBodyJsonDepthLimit)
        .def_readwrite("m_pcreMatchLimit", &RulesSetProperties::m_pcreMatchLimit)
        .def_readwrite("m_requestBodyLimit", &RulesSetProperties::m_requestBodyLimit)
        .def_readwrite("m_requestBodyNoFilesLimit", &RulesSetProperties::m_requestBodyNoFilesLimit)
        .def_readwrite("m_responseBodyLimit", &RulesSetProperties::m_responseBodyLimit)
        .def_readwrite("m_uploadFileLimit", &RulesSetProperties::m_uploadFileLimit)
        .def_readwrite("m_uploadFileMode", &RulesSetProperties::m_uploadFileMode)
        .def_readonly("m_debugLog", &RulesSetProperties::m_debugLog)
        .def_readwrite("m_remoteRulesActionOnFailed", &RulesSetProperties::m_remoteRulesActionOnFailed)
        .def_readwrite("m_secRuleEngine", &RulesSetProperties::m_secRuleEngine)
        .def_readonly("m_exceptions", &RulesSetProperties::m_exceptions)
        .def_readwrite("m_components", &RulesSetProperties::m_components)
        .def_property_readonly("m_parserError", [](const RulesSetProperties &p) {
            return payload_str(p.m_parserError.str());
        })
        .def_readwrite("m_responseBodyTypeToBeInspected", &RulesSetProperties::m_responseBodyTypeToBeInspected)
        .def_readwrite("m_httpblKey", &RulesSetProperties::m_httpblKey)
        .def_readwrite("m_uploadDirectory", &RulesSetProperties::m_uploadDirectory)
        .def_readwrite("m_uploadTmpDirectory", &RulesSetProperties::m_uploadTmpDirectory)
        .def_readwrite("m_secArgumentSeparator", &RulesSetProperties::m_secArgumentSeparator)
        .def_readwrite("m_secWebAppId", &RulesSetProperties::m_secWebAppId)
        // One list of actions for each phase
        .def_property_readonly("m_defaultActions", [](const RulesSetProperties &p) {
            return std::vector<std::vector<std::shared_ptr<Action>>>(
                std::begin(p.m_defaultActions), std::end(p.m_defaultActions));
        })
        .def_readwrite("m_unicodeMapTable", &RulesSetProperties::m_unicodeMapTable);

    py::enum_<RulesSetProperties::ConfigBoolean>(rulesProperties, "ConfigBoolean")
        .value("TrueConfigBoolean", RulesSetProperties::ConfigBoolean::TrueConfigBoolean)
        .value("FalseConfigBoolean", RulesSetProperties::ConfigBoolean::FalseConfigBoolean)
        .value("PropertyNotSetConfigBoolean", RulesSetProperties::ConfigBoolean::PropertyNotSetConfigBoolean)
        .export_values();

    py::enum_<RulesSetProperties::RuleEngine>(rulesProperties, "RuleEngine")
        .value("DisabledRuleEngine", RulesSetProperties::RuleEngine::DisabledRuleEngine)
        .value("EnabledRuleEngine", RulesSetProperties::RuleEngine::EnabledRuleEngine)
        .value("DetectionOnlyRuleEngine", RulesSetProperties::RuleEngine::DetectionOnlyRuleEngine)
        .value("PropertyNotSetRuleEngine", RulesSetProperties::RuleEngine::PropertyNotSetRuleEngine)
        .export_values();

    py::enum_<RulesSetProperties::BodyLimitAction>(rulesProperties, "BodyLimitAction")
        .value("ProcessPartialBodyLimitAction", RulesSetProperties::BodyLimitAction::ProcessPartialBodyLimitAction)
        .value("RejectBodyLimitAction", RulesSetProperties::BodyLimitAction::RejectBodyLimitAction)
        .value("PropertyNotSetBodyLimitAction", RulesSetProperties::BodyLimitAction::PropertyNotSetBodyLimitAction)
        .export_values();

    py::enum_<RulesSetProperties::OnFailedRemoteRulesAction>(rulesProperties, "OnFailedRemoteRulesAction")
        .value("AbortOnFailedRemoteRulesAction", RulesSetProperties::OnFailedRemoteRulesAction::AbortOnFailedRemoteRulesAction)
        .value("WarnOnFailedRemoteRulesAction", RulesSetProperties::OnFailedRemoteRulesAction::WarnOnFailedRemoteRulesAction)
        .value("PropertyNotSetRemoteRulesAction", RulesSetProperties::OnFailedRemoteRulesAction::PropertyNotSetRemoteRulesAction)
        .export_values();
}
