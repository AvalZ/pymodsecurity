#pragma once

#include <pybind11/pybind11.h>
#include <modsecurity/variable_origin.h>
#include <modsecurity/variable_value.h>

#include <memory>
#include <string>
#include <vector>

// Request data can hold any byte. Decode it as UTF-8 and keep the invalid bytes
// as surrogates, so that value.encode("utf-8", "surrogateescape") restores them.
inline pybind11::str payload_str(const std::string &s)
{
    PyObject *decoded = PyUnicode_DecodeUTF8(s.data(), (Py_ssize_t) s.size(), "surrogateescape");
    if (decoded == nullptr) {
        throw pybind11::error_already_set();
    }
    return pybind11::reinterpret_steal<pybind11::str>(decoded);
}

inline pybind11::object optional_payload_str(const std::string &s)
{
    return payload_str(s);
}

// Works for both std::unique_ptr<std::string> and std::shared_ptr<std::string>.
template <typename Pointer>
pybind11::object optional_payload_str(const Pointer &s)
{
    if (!s) {
        return pybind11::none();
    }
    return payload_str(*s);
}

// pybind11 cannot use std::shared_ptr<std::string> as a holder, so expose those
// members as plain strings. The setter does not accept None because libmodsecurity
// dereferences these pointers without checking them.
template <typename Class, typename Owner>
void def_string(Class &cls, const char *name, std::shared_ptr<std::string> Owner::*member)
{
    using Type = typename Class::type;
    cls.def_property(name,
        [member](const Type &self) { return optional_payload_str(self.*member); },
        [member](Type &self, const std::string &value) {
            self.*member = std::make_shared<std::string>(value);
        });
}

// The same members are std::string in newer versions of libmodsecurity.
template <typename Class, typename Owner>
void def_string(Class &cls, const char *name, std::string Owner::*member)
{
    using Type = typename Class::type;
    cls.def_property(name,
        [member](const Type &self) { return payload_str(self.*member); },
        [member](Type &self, const std::string &value) { self.*member = value; });
}

template <typename Class, typename Owner>
void def_string(Class &cls, const char *name, const std::string Owner::*member)
{
    using Type = typename Class::type;
    cls.def_property_readonly(name, [member](const Type &self) { return payload_str(self.*member); });
}

// Some members became const in newer versions of libmodsecurity: make them read-only there.
template <typename Class, typename Owner, typename Member>
void def_member(Class &cls, const char *name, Member Owner::*member)
{
    cls.def_readwrite(name, member);
}

template <typename Class, typename Owner, typename Member>
void def_member(Class &cls, const char *name, const Member Owner::*member)
{
    cls.def_readonly(name, member);
}

// The resolve functions fill a vector with objects that the caller must delete.
// Hand their ownership to Python.
inline pybind11::list take_variable_values(std::vector<const modsecurity::VariableValue *> &values)
{
    pybind11::list result;
    for (const modsecurity::VariableValue *&value : values) {
        std::unique_ptr<modsecurity::VariableValue> owned(
            const_cast<modsecurity::VariableValue *>(value));
        value = nullptr;
        pybind11::object object = pybind11::cast(owned.get(), pybind11::return_value_policy::take_ownership);
        owned.release();
        result.append(object);
    }
    return result;
}
