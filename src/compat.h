#pragma once

// Differences between the libmodsecurity versions that the bindings support.

#include <pybind11/pybind11.h>
#include <modsecurity/modsecurity.h>
#include <modsecurity/rule_message.h>
#include <modsecurity/rule_with_actions.h>
#include <modsecurity/transaction.h>

#include <memory>
#include <string>

#include "helpers.h"

// 3.0.14 replaced most std::shared_ptr members and arguments with values and references
#define MODSEC_REFERENCE_API (MODSECURITY_VERSION_NUM >= 30140100)
// 3.0.15 changed the types of the numeric settings, among other things
#define MODSEC_CONFIG_VALUE_API (MODSECURITY_VERSION_NUM >= 30150100)

#if MODSEC_REFERENCE_API
using MessageArg = modsecurity::RuleMessage &;
inline MessageArg message_arg(const std::shared_ptr<modsecurity::RuleMessage> &message) { return *message; }
inline const modsecurity::RuleMessage &message_ref(const modsecurity::RuleMessage &message) { return message; }
inline std::shared_ptr<modsecurity::RuleMessage> make_message(modsecurity::RuleWithActions &rule,
    modsecurity::Transaction &transaction)
{
    return std::make_shared<modsecurity::RuleMessage>(rule, transaction);
}
#else
using MessageArg = std::shared_ptr<modsecurity::RuleMessage>;
inline MessageArg message_arg(const std::shared_ptr<modsecurity::RuleMessage> &message) { return message; }
inline const modsecurity::RuleMessage *message_ref(const modsecurity::RuleMessage &message) { return &message; }
inline std::shared_ptr<modsecurity::RuleMessage> make_message(modsecurity::RuleWithActions &rule,
    modsecurity::Transaction &transaction)
{
    return std::make_shared<modsecurity::RuleMessage>(&rule, &transaction);
}
#endif

// Copy a message that belongs to libmodsecurity. Since 3.0.14 a message refers to its
// transaction, so the copy must keep the Python transaction alive.
inline pybind11::object copy_message(const modsecurity::RuleMessage &message)
{
    pybind11::object copy = pybind11::cast(std::make_shared<modsecurity::RuleMessage>(message));
#if MODSEC_REFERENCE_API
    pybind11::object transaction = pybind11::cast(&message.m_transaction,
        pybind11::return_value_policy::reference);
    pybind11::detail::keep_alive_impl(copy, transaction);
#endif
    return copy;
}
