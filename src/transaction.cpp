#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <memory.h>
#include <modsecurity/rule_message.h>
#include <modsecurity/rule.h>
#include <modsecurity/rules.h>
#include <modsecurity/rules_set.h>
#include <modsecurity/modsecurity.h>
#include <modsecurity/transaction.h>

#include "compat.h"

namespace py = pybind11;
using modsecurity::Transaction;
using modsecurity::ModSecurity;
using modsecurity::Rules;
using modsecurity::RulesSet;
using modsecurity::RuleMessage;

// The callback data must stay valid as long as the transaction, so point to the
// buffer inside the Python object instead of a temporary copy.
static void *log_cb_data(const py::object &data)
{
    const char *buffer = nullptr;
    if (data.is_none()) {
        return nullptr;
    }
    if (PyUnicode_Check(data.ptr())) {
        buffer = PyUnicode_AsUTF8(data.ptr());
    } else if (PyBytes_Check(data.ptr())) {
        buffer = PyBytes_AsString(data.ptr());
    } else {
        throw py::type_error("logCbData must be str, bytes or None");
    }
    if (buffer == nullptr) {
        throw py::error_already_set();
    }
    return (void *) buffer;
}

void init_transaction(py::module &m)
{
    py::class_<Transaction> transaction(m, "Transaction");

    py::enum_<Transaction::RequestBodyType>(transaction, "RequestBodyType")
        .value("UnknownFormat", Transaction::RequestBodyType::UnknownFormat)
        .value("MultiPartRequestBody", Transaction::RequestBodyType::MultiPartRequestBody)
        .value("WWWFormUrlEncoded", Transaction::RequestBodyType::WWWFormUrlEncoded)
        .value("JSONRequestBody", Transaction::RequestBodyType::JSONRequestBody)
        .value("XMLRequestBody", Transaction::RequestBodyType::XMLRequestBody)
        .export_values();

    // Transaction stores its arguments as raw pointers, so they must outlive it
    transaction
        .def(py::init([](ModSecurity *ms, RulesSet *rules) {
            return std::unique_ptr<Transaction>(new Transaction(ms, rules, nullptr));
        }), py::keep_alive<1, 2>(), py::keep_alive<1, 3>())
        .def(py::init([](ModSecurity *ms, RulesSet *rules, py::object logCbData) {
            return std::unique_ptr<Transaction>(new Transaction(ms, rules, log_cb_data(logCbData)));
        }), py::keep_alive<1, 2>(), py::keep_alive<1, 3>(), py::keep_alive<1, 4>())
        .def(py::init([](ModSecurity *ms, RulesSet *rules, std::string id, py::object logCbData) {
            return std::unique_ptr<Transaction>(new Transaction(ms, rules, &id[0], log_cb_data(logCbData)));
        }), py::keep_alive<1, 2>(), py::keep_alive<1, 3>(), py::keep_alive<1, 5>(),
            py::arg("ms"), py::arg("rules"), py::arg("id"), py::arg("logCbData"))
        .def("processConnection", &Transaction::processConnection)
        .def("processURI", &Transaction::processURI)
        .def("processRequestHeaders", &Transaction::processRequestHeaders)
        .def("addRequestHeader", (int (Transaction::*)(const std::string &, const std::string &)) & Transaction::addRequestHeader)
        .def("addRequestHeader", (int (Transaction::*)(const unsigned char *, const unsigned char *)) & Transaction::addRequestHeader)
        .def("addRequestHeader", (int (Transaction::*)(const unsigned char *, size_t, const unsigned char *, size_t)) & Transaction::addRequestHeader)
        .def("processRequestBody", &Transaction::processRequestBody)
        .def("appendRequestBody", [](Transaction &tr, std::string &str) {
            return tr.appendRequestBody((const unsigned char*) str.c_str(), str.length());
        })
        .def("requestBodyFromFile", &Transaction::requestBodyFromFile)
        .def("processResponseHeaders", &Transaction::processResponseHeaders)
        .def("addResponseHeader", (int (Transaction::*)(const std::string &, const std::string &)) & Transaction::addResponseHeader)
        .def("addResponseHeader", (int (Transaction::*)(const unsigned char *, const unsigned char *)) & Transaction::addResponseHeader)
        .def("addResponseHeader", (int (Transaction::*)(const unsigned char *, size_t, const unsigned char *, size_t)) & Transaction::addResponseHeader)
        .def("processResponseBody", &Transaction::processResponseBody)
        .def("appendResponseBody", [](Transaction &tr, std::string &str) {
            return tr.appendResponseBody((const unsigned char*) str.c_str(), str.length());
        })
        .def("processLogging", &Transaction::processLogging)
        .def("updateStatusCode", &Transaction::updateStatusCode)
        .def("intervention", &Transaction::intervention)
        .def("addArgument", &Transaction::addArgument)
        .def("extractArguments", &Transaction::extractArguments)
        .def("getResponseBody", &Transaction::getResponseBody)
        .def("getResponseBodyLength", &Transaction::getResponseBodyLength)
        .def("getRequestBodyLength", &Transaction::getRequestBodyLength)
        .def("serverLog", [](Transaction &tr, std::shared_ptr<RuleMessage> ruleMessage) {
            tr.serverLog(message_arg(ruleMessage));
        }, py::arg("ruleMessage").none(false))
#ifndef NO_LOGS
        .def("debug", &Transaction::debug)
#endif
        .def("isInsideAMarker", &Transaction::isInsideAMarker)
        .def("getCurrentMarker", [](const Transaction &tr) -> py::object {
            // Terminates the process when there is no marker
            if (!tr.isInsideAMarker()) {
                return py::none();
            }
            return optional_payload_str(tr.getCurrentMarker());
        })
        .def("addMarker", [](Transaction &tr, const std::string &name) {
            tr.addMarker(std::make_shared<std::string>(name));
        })
        .def("removeMarker", &Transaction::removeMarker)
        .def("getRuleEngineState", &Transaction::getRuleEngineState)
        .def("toJSON", &Transaction::toJSON)
#if MODSEC_CONFIG_VALUE_API
        .def("toOldAuditLogFormat", &Transaction::toOldAuditLogFormat,
            py::arg("parts"), py::arg("trailer"), py::arg("header") = "")
#else
        .def("toOldAuditLogFormat", &Transaction::toOldAuditLogFormat)
#endif
        .def("toOldAuditLogFormatIndex", &Transaction::toOldAuditLogFormatIndex)
        .def_readwrite("m_httpVersion", &Transaction::m_httpVersion)
        .def_readwrite("m_uri", &Transaction::m_uri)
        .def_readwrite("m_ARGScombinedSizeDouble", &Transaction::m_ARGScombinedSizeDouble)
        .def_readwrite("m_clientPort", &Transaction::m_clientPort)
        .def_readwrite("m_highestSeverityAction", &Transaction::m_highestSeverityAction)
        .def_readwrite("m_httpCodeReturned", &Transaction::m_httpCodeReturned)
        .def_readwrite("m_serverPort", &Transaction::m_serverPort)
        .def_readwrite("m_ms", &Transaction::m_ms)
        .def_readwrite("m_requestBodyType", &Transaction::m_requestBodyType)
        .def_readwrite("m_requestBodyProcessor", &Transaction::m_requestBodyProcessor)
        .def_readwrite("m_ruleRemoveById", &Transaction::m_ruleRemoveById)
        .def_readwrite("m_ruleRemoveByIdRange", &Transaction::m_ruleRemoveByIdRange)
        .def_readwrite("m_ruleRemoveByTag", &Transaction::m_ruleRemoveByTag)
        .def_readwrite("m_ruleRemoveTargetByTag", &Transaction::m_ruleRemoveTargetByTag)
        .def_readwrite("m_ruleRemoveTargetById", &Transaction::m_ruleRemoveTargetById)
        .def_readwrite("m_requestBodyAccess", &Transaction::m_requestBodyAccess)
        .def_readwrite("m_auditLogModifier", &Transaction::m_auditLogModifier)
        .def_readwrite("m_ctlAuditEngine", &Transaction::m_ctlAuditEngine)
        .def_property_readonly("m_requestBody", [](const Transaction &tr) {
            return py::bytes(tr.m_requestBody.str());
        })
        .def_property_readonly("m_responseBody", [](const Transaction &tr) {
            return py::bytes(tr.m_responseBody.str());
        })
#if MODSEC_REFERENCE_API
        .def_property_readonly("m_rulesMessages", [](const Transaction &tr) {
            py::list messages;
            for (const auto &message : tr.m_rulesMessages) {
                messages.append(copy_message(message));
            }
            return messages;
        })
#else
        .def_readwrite("m_rulesMessages", &Transaction::m_rulesMessages)
#endif
        .def_readwrite("m_skip_next", &Transaction::m_skip_next)
        // An int: the names of the AllowType values are not in the public headers
        .def_property("m_allowType", [](const Transaction &tr) {
            return static_cast<int>(tr.m_allowType);
        }, [](Transaction &tr, int value) {
            tr.m_allowType = static_cast<modsecurity::actions::disruptive::AllowType>(value);
        })
        .def_readonly("m_collections", &Transaction::m_collections)
        // Not bound: m_xml, m_json and m_multipartPartTmpFiles, whose types the public
        // headers only forward declare.
        .def_property("m_uri_decoded", [](const Transaction &tr) {
            return payload_str(tr.m_uri_decoded);
        }, [](Transaction &tr, const std::string &value) {
            tr.m_uri_decoded = value;
        })
        .def_readwrite("m_actions", &Transaction::m_actions)
        .def_readwrite("m_it", &Transaction::m_it)
        .def_readwrite("m_matched", &Transaction::m_matched)
        .def_readwrite("m_secRuleEngine", &Transaction::m_secRuleEngine)
        .def_readwrite("m_variableDuration", &Transaction::m_variableDuration)
        .def_readwrite("m_variableEnvs", &Transaction::m_variableEnvs)
        .def_readwrite("m_variableHighestSeverityAction", &Transaction::m_variableHighestSeverityAction)
        .def_readwrite("m_variableRemoteUser", &Transaction::m_variableRemoteUser)
        .def_readwrite("m_variableTime", &Transaction::m_variableTime)
        .def_readwrite("m_variableTimeDay", &Transaction::m_variableTimeDay)
        .def_readwrite("m_variableTimeEpoch", &Transaction::m_variableTimeEpoch)
        .def_readwrite("m_variableTimeHour", &Transaction::m_variableTimeHour)
        .def_readwrite("m_variableTimeMin", &Transaction::m_variableTimeMin)
        .def_readwrite("m_variableTimeSec", &Transaction::m_variableTimeSec)
        .def_readwrite("m_variableTimeWDay", &Transaction::m_variableTimeWDay)
        .def_readwrite("m_variableTimeYear", &Transaction::m_variableTimeYear)
        .def_readonly("m_variableOffset", &Transaction::m_variableOffset)
        .def_readonly("m_variableRequestHeadersNames", &Transaction::m_variableRequestHeadersNames)
        .def_readonly("m_variableResponseContentType", &Transaction::m_variableResponseContentType)
        .def_readonly("m_variableResponseHeadersNames", &Transaction::m_variableResponseHeadersNames)
        .def_readonly("m_variableARGScombinedSize", &Transaction::m_variableARGScombinedSize)
        .def_readonly("m_variableAuthType", &Transaction::m_variableAuthType)
        .def_readonly("m_variableFilesCombinedSize", &Transaction::m_variableFilesCombinedSize)
        .def_readonly("m_variableFullRequest", &Transaction::m_variableFullRequest)
        .def_readonly("m_variableFullRequestLength", &Transaction::m_variableFullRequestLength)
        .def_readonly("m_variableInboundDataError", &Transaction::m_variableInboundDataError)
        .def_readonly("m_variableMatchedVar", &Transaction::m_variableMatchedVar)
        .def_readonly("m_variableMatchedVarName", &Transaction::m_variableMatchedVarName)
        .def_readonly("m_variableMscPcreError", &Transaction::m_variableMscPcreError)
        .def_readonly("m_variableMscPcreLimitsExceeded", &Transaction::m_variableMscPcreLimitsExceeded)
        .def_readonly("m_variableMultipartBoundaryQuoted", &Transaction::m_variableMultipartBoundaryQuoted)
        .def_readonly("m_variableMultipartBoundaryWhiteSpace", &Transaction::m_variableMultipartBoundaryWhiteSpace)
        .def_readonly("m_variableMultipartCrlfLFLines", &Transaction::m_variableMultipartCrlfLFLines)
        .def_readonly("m_variableMultipartDataAfter", &Transaction::m_variableMultipartDataAfter)
        .def_readonly("m_variableMultipartDataBefore", &Transaction::m_variableMultipartDataBefore)
        .def_readonly("m_variableMultipartFileLimitExceeded", &Transaction::m_variableMultipartFileLimitExceeded)
        .def_readonly("m_variableMultipartHeaderFolding", &Transaction::m_variableMultipartHeaderFolding)
        .def_readonly("m_variableMultipartInvalidHeaderFolding", &Transaction::m_variableMultipartInvalidHeaderFolding)
        .def_readonly("m_variableMultipartInvalidPart", &Transaction::m_variableMultipartInvalidPart)
        .def_readonly("m_variableMultipartInvalidQuoting", &Transaction::m_variableMultipartInvalidQuoting)
        .def_readonly("m_variableMultipartLFLine", &Transaction::m_variableMultipartLFLine)
        .def_readonly("m_variableMultipartMissingSemicolon", &Transaction::m_variableMultipartMissingSemicolon)
        .def_readonly("m_variableMultipartStrictError", &Transaction::m_variableMultipartStrictError)
        .def_readonly("m_variableMultipartUnmatchedBoundary", &Transaction::m_variableMultipartUnmatchedBoundary)
        .def_readonly("m_variableOutboundDataError", &Transaction::m_variableOutboundDataError)
        .def_readonly("m_variablePathInfo", &Transaction::m_variablePathInfo)
        .def_readonly("m_variableQueryString", &Transaction::m_variableQueryString)
        .def_readonly("m_variableRemoteAddr", &Transaction::m_variableRemoteAddr)
        .def_readonly("m_variableRemoteHost", &Transaction::m_variableRemoteHost)
        .def_readonly("m_variableRemotePort", &Transaction::m_variableRemotePort)
        .def_readonly("m_variableReqbodyError", &Transaction::m_variableReqbodyError)
        .def_readonly("m_variableReqbodyErrorMsg", &Transaction::m_variableReqbodyErrorMsg)
        .def_readonly("m_variableReqbodyProcessorError", &Transaction::m_variableReqbodyProcessorError)
        .def_readonly("m_variableReqbodyProcessorErrorMsg", &Transaction::m_variableReqbodyProcessorErrorMsg)
        .def_readonly("m_variableReqbodyProcessor", &Transaction::m_variableReqbodyProcessor)
        .def_readonly("m_variableRequestBasename", &Transaction::m_variableRequestBasename)
        .def_readonly("m_variableRequestBody", &Transaction::m_variableRequestBody)
        .def_readonly("m_variableRequestBodyLength", &Transaction::m_variableRequestBodyLength)
        .def_readonly("m_variableRequestFilename", &Transaction::m_variableRequestFilename)
        .def_readonly("m_variableRequestLine", &Transaction::m_variableRequestLine)
        .def_readonly("m_variableRequestMethod", &Transaction::m_variableRequestMethod)
        .def_readonly("m_variableRequestProtocol", &Transaction::m_variableRequestProtocol)
        .def_readonly("m_variableRequestURI", &Transaction::m_variableRequestURI)
        .def_readonly("m_variableRequestURIRaw", &Transaction::m_variableRequestURIRaw)
        .def_readonly("m_variableResource", &Transaction::m_variableResource)
        .def_readonly("m_variableResponseBody", &Transaction::m_variableResponseBody)
        .def_readonly("m_variableResponseContentLength", &Transaction::m_variableResponseContentLength)
        .def_readonly("m_variableResponseProtocol", &Transaction::m_variableResponseProtocol)
        .def_readonly("m_variableResponseStatus", &Transaction::m_variableResponseStatus)
        .def_readonly("m_variableServerAddr", &Transaction::m_variableServerAddr)
        .def_readonly("m_variableServerName", &Transaction::m_variableServerName)
        .def_readonly("m_variableServerPort", &Transaction::m_variableServerPort)
        .def_readonly("m_variableSessionID", &Transaction::m_variableSessionID)
        .def_readonly("m_variableUniqueID", &Transaction::m_variableUniqueID)
        .def_readonly("m_variableUrlEncodedError", &Transaction::m_variableUrlEncodedError)
        .def_readonly("m_variableUserID", &Transaction::m_variableUserID)
        .def_readonly("m_variableArgs", &Transaction::m_variableArgs)
        .def_readonly("m_variableArgsGet", &Transaction::m_variableArgsGet)
        .def_readonly("m_variableArgsPost", &Transaction::m_variableArgsPost)
        .def_readonly("m_variableFilesSizes", &Transaction::m_variableFilesSizes)
        .def_readonly("m_variableFilesNames", &Transaction::m_variableFilesNames)
        .def_readonly("m_variableFilesTmpContent", &Transaction::m_variableFilesTmpContent)
        .def_readonly("m_variableMultipartFileName", &Transaction::m_variableMultipartFileName)
        .def_readonly("m_variableMultipartName", &Transaction::m_variableMultipartName)
        .def_readonly("m_variableMatchedVarsNames", &Transaction::m_variableMatchedVarsNames)
        .def_readonly("m_variableMatchedVars", &Transaction::m_variableMatchedVars)
        .def_readonly("m_variableFiles", &Transaction::m_variableFiles)
        .def_readonly("m_variableRequestCookies", &Transaction::m_variableRequestCookies)
        .def_readonly("m_variableRequestHeaders", &Transaction::m_variableRequestHeaders)
        .def_readonly("m_variableResponseHeaders", &Transaction::m_variableResponseHeaders)
        .def_readonly("m_variableGeo", &Transaction::m_variableGeo)
        .def_readonly("m_variableRequestCookiesNames", &Transaction::m_variableRequestCookiesNames)
        .def_readonly("m_variableFilesTmpNames", &Transaction::m_variableFilesTmpNames)
        .def_readonly("m_variableMultipartPartHeaders", &Transaction::m_variableMultipartPartHeaders)
        .def_readonly("m_variableArgsNames", &Transaction::m_variableArgsNames)
        .def_readonly("m_variableArgsGetNames", &Transaction::m_variableArgsGetNames)
        .def_readonly("m_variableArgsPostNames", &Transaction::m_variableArgsPostNames);
    def_string(transaction, "m_clientIpAddress", &Transaction::m_clientIpAddress);
    def_string(transaction, "m_serverIpAddress", &Transaction::m_serverIpAddress);
    def_string(transaction, "m_uri_no_query_string_decoded", &Transaction::m_uri_no_query_string_decoded);
    def_string(transaction, "m_id", &Transaction::m_id);
    def_member(transaction, "m_creationTimeStamp", &Transaction::m_creationTimeStamp);
    def_member(transaction, "m_rules", &Transaction::m_rules);
    def_member(transaction, "m_timeStamp", &Transaction::m_timeStamp);
}
