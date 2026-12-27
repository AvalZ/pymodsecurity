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
void def_shared_string(Class &cls, const char *name, std::shared_ptr<std::string> Owner::*member)
{
    using Type = typename Class::type;
    cls.def_property(name,
        [member](const Type &self) { return optional_payload_str(self.*member); },
        [member](Type &self, const std::string &value) {
            self.*member = std::make_shared<std::string>(value);
        });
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
