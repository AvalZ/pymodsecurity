import gc
import inspect

import pytest

import ModSecurity as ms

RULES = r'''
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecPcreMatchLimit 1234
SecArgumentsLimit 77
SecDefaultAction "phase:2,log,auditlog,pass"
SecAction "id:1,phase:1,nolog,pass,setvar:tx.score=5"
SecRule ARGS:q "@streq 2" "id:4,phase:2,pass,log,msg:'q is 2'"
SecRule ARGS "@rx <script" "id:2,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase,msg:'XSS found',logdata:'%{MATCHED_VAR}',severity:CRITICAL,tag:'attack-xss',rev:'3',ver:'v1',chain"
SecRule REQUEST_METHOD "@streq GET" "t:none"
SecRule ARGS "@contains nothing" "id:3,phase:2,pass,nolog,multiMatch,t:none,t:lowercase"
SecMarker END_OF_RULES
'''


@pytest.fixture
def rules():
    rules = ms.RulesSet()
    assert rules.load(RULES) > 0, rules.getParserError()
    return rules


@pytest.fixture
def messages(modsec):
    messages = []
    modsec.setServerLogCb2(lambda data, message: messages.append(message),
                           ms.LogProperty.RuleMessageLogProperty)
    return messages


@pytest.fixture
def transaction(modsec, messages, rules):
    transaction = ms.Transaction(modsec, rules, 'my-id', None)
    transaction.processConnection('10.0.0.1', 1234, '10.0.0.2', 80)
    transaction.processURI('/a%20b?q=%3CScript&q=2&bin=%FF', 'GET', '1.1')
    transaction.addRequestHeader('Host', 'example.com')
    transaction.processRequestHeaders()
    transaction.processRequestBody()
    return transaction


def find_rule(rules, rule_id):
    for phase in rules.m_rulesSetPhases:
        for rule in phase:
            if getattr(rule, 'm_ruleId', None) == rule_id:
                return rule
    raise AssertionError('rule %d not found' % rule_id)


def read_properties(obj):
    for name, _ in inspect.getmembers(type(obj), lambda m: isinstance(m, property)):
        getattr(obj, name)


def test_every_property_is_readable(modsec, rules, transaction, messages):
    rule = find_rule(rules, 2)
    for obj in (modsec, rules, transaction, messages[0], rule,
                rules.m_auditLog, rules.m_debugLog, rules.m_exceptions,
                rules.m_unicodeMapTable, transaction.m_collections,
                transaction.m_variableArgs, transaction.m_variableArgsNames,
                transaction.m_variableRequestMethod,
                rule.getActionsByName('t:lowercase', transaction)[0]):
        read_properties(obj)


def test_transaction_strings(transaction):
    assert transaction.m_id == 'my-id'
    assert transaction.m_clientIpAddress == '10.0.0.1'
    assert transaction.m_serverIpAddress == '10.0.0.2'
    assert transaction.m_uri_no_query_string_decoded == '/a b'
    transaction.m_clientIpAddress = '10.0.0.3'
    assert transaction.m_clientIpAddress == '10.0.0.3'
    with pytest.raises(TypeError):
        transaction.m_clientIpAddress = None


def test_invalid_utf8_is_preserved(transaction):
    value, = transaction.m_variableArgs.resolve('bin')
    assert value.getValue().encode('utf-8', 'surrogateescape') == b'\xff'
    assert '\udcff' in transaction.m_uri_decoded


def test_transaction_enums(modsec, rules):
    transaction = ms.Transaction(modsec, rules)
    transaction.addRequestHeader('Content-Type', 'application/x-www-form-urlencoded')
    assert transaction.m_requestBodyType == ms.Transaction.RequestBodyType.WWWFormUrlEncoded
    assert transaction.m_allowType == 0
    transaction.m_ctlAuditEngine = ms.audit_log.AuditLog.AuditLogStatus.OnAuditLogStatus
    assert transaction.m_ctlAuditEngine == ms.audit_log.AuditLog.AuditLogStatus.OnAuditLogStatus


def test_transaction_bodies(modsec, rules):
    transaction = ms.Transaction(modsec, rules)
    transaction.appendRequestBody(b'a=\xff\x00b')
    transaction.addResponseHeader('Content-Type', 'text/plain')
    transaction.appendResponseBody(b'\xfe')
    assert transaction.m_requestBody == b'a=\xff\x00b'
    assert transaction.m_responseBody == b'\xfe'


def test_transaction_markers(modsec, rules):
    transaction = ms.Transaction(modsec, rules)
    assert transaction.getCurrentMarker() is None
    transaction.addMarker('END')
    assert transaction.isInsideAMarker()
    assert transaction.getCurrentMarker() == 'END'
    transaction.removeMarker()
    assert not transaction.isInsideAMarker()


def test_transaction_keeps_its_arguments_alive():
    received = []

    def make():
        modsec = ms.ModSecurity()
        modsec.setServerLogCb(lambda data, message: received.append(data))
        rules = ms.RulesSet()
        rules.load(RULES)
        return ms.Transaction(modsec, rules, ''.join(['call', 'back']))

    transaction = make()
    gc.collect()
    transaction.processURI('/?q=2', 'GET', '1.1')
    transaction.processRequestHeaders()
    transaction.processRequestBody()
    assert received == ['callback']


def test_variables(transaction):
    args = transaction.m_variableArgs
    assert len(args) == 3
    assert sorted(v.getValue() for v in args.resolve('q')) == ['2', '<Script']
    assert args.resolveFirst('missing') is None
    assert {v.getKeyWithCollection() for v in args.resolve()} == {'ARGS:q', 'ARGS:bin'}
    assert {v.getValue() for v in transaction.m_variableArgsNames.resolve()} == {'q', 'bin'}
    method = transaction.m_variableRequestMethod
    assert method.resolveFirst() == method.evaluate() == 'GET'
    assert method.resolve()[0].getValue() == 'GET'
    assert transaction.m_variableAuthType.resolveFirst() is None


def test_variable_origins(transaction):
    value = transaction.m_variableRequestMethod.resolve()[0]
    count = len(value.getOrigin())
    assert count > 0
    origin = ms.VariableOrigin()
    origin.m_offset = 4
    origin.m_length = 2
    value.addOrigin(origin)
    assert len(value.getOrigin()) == count + 1
    assert value.getOrigin()[-1].toText() == 'v4,2'


def test_collections(modsec, transaction):
    tx = transaction.m_collections.m_tx_collection
    assert tx.resolveFirst('score') == '5'
    assert tx.resolveFirst('missing') is None
    tx.storeOrUpdateFirst('score', '9')
    assert [v.getValue() for v in tx.resolveSingleMatch('score')] == ['9']
    getattr(tx, 'del')('score')
    assert tx.resolveFirst('score') is None

    modsec.m_ip_collection.storeOrUpdateFirst('hits', '10.0.0.1', '3')
    assert modsec.m_ip_collection.resolveFirst('hits', '10.0.0.1') == '3'
    assert transaction.m_collections.m_ip_collection.resolveFirst('10.0.0.1::hits') == '3'


def test_rule_message(rules, transaction, messages):
    # libmodsecurity does not send messages of disruptive rules to the callback
    message, = messages
    assert message.m_ruleId == 4
    assert [m.m_ruleId for m in transaction.m_rulesMessages] == [4, 2]
    assert message.m_id == 'my-id'
    assert message.m_clientIpAddress == '10.0.0.1'
    assert message.m_serverIpAddress == '10.0.0.2'
    assert message.m_uriNoQueryStringDecoded == '/a b'
    assert isinstance(message.m_ruleFile, str)
    assert message.m_rule.m_ruleId == 4
    info = ms.RuleMessage.LogMessageInfo.ClientLogMessageInfo
    assert ms.RuleMessage.slog(message) == message.log()
    assert ms.RuleMessage.slog(message, int(info)) == message.log(int(info))
    transaction.serverLog(message)
    assert len(messages) == 2
    message.clean()
    assert message.m_data == b''


def test_rule_classes(rules, transaction):
    rule = find_rule(rules, 2)
    assert isinstance(rule, ms.RuleWithOperator)
    assert rule.getOperatorName() == 'Rx'
    assert rule.getReference() == '2'
    assert rule.isChained() and rule.hasDisruptiveAction()
    assert rule.m_rev == '3' and rule.m_ver == 'v1'
    assert rule.severity() == 2
    assert rule.msg(transaction) == 'XSS found'
    assert rule.containsTag('attack-xss', transaction)
    assert rule.getActionsByName('t:lowercase', transaction)[0].m_name == 't:lowercase'
    child = rule.m_chainedRuleChild
    assert child.getOperatorName() == 'StrEq'
    assert child.m_chainedRuleParent is rule
    assert child.msg(transaction) is None
    assert child.logData(transaction) is None
    assert child.severity() is None

    assert type(find_rule(rules, 1)) is ms.RuleUnconditional
    markers = [r for phase in rules.m_rulesSetPhases for r in phase if r.isMarker()]
    assert markers
    if hasattr(ms.RuleMarker, 'getName'):  # not available with libmodsecurity 3.0.14 to 3.0.18
        assert markers[0].getName() == 'END_OF_RULES'
    with pytest.raises(TypeError):
        ms.Rule()


def test_rule_outlives_rules_set():
    rules = ms.RulesSet()
    rules.load(RULES)
    rule = find_rule(rules, 2)
    del rules
    gc.collect()
    assert rule.getOperatorName() == 'Rx'


def test_run_a_single_rule(rules, transaction):
    rule = find_rule(rules, 2)
    (value, path), = rule.executeTransformations(transaction, b'%3CSCRIPT\xff')
    assert value == b'<script\xff'
    assert path == 't:urlDecodeUni,t:lowercase'
    assert rule.executeOperatorAt(transaction, 'ARGS:x', value)
    assert not rule.executeOperatorAt(transaction, 'ARGS:x', b'%3CSCRIPT')
    message = ms.RuleMessage(rule, transaction)
    assert rule.evaluate(transaction, message)
    assert message.m_message == 'XSS found'
    assert not find_rule(rules, 3).evaluate(transaction)
    assert [v for v, _ in find_rule(rules, 3).executeTransformations(transaction, 'AB')] == [b'AB', b'ab']


def test_indexes_are_checked(rules):
    phases = rules.m_rulesSetPhases
    assert len(phases) == int(ms.Phases.NUMBER_OF_PHASES)
    with pytest.raises(IndexError):
        phases[len(phases)]
    with pytest.raises(IndexError):
        phases[0].at(len(phases[0]))
    with pytest.raises(ValueError):
        find_rule(rules, 2).setPhase(100)
    with pytest.raises(IndexError):
        ms.UnicodeMapHolder().at(65536)


def test_rules_set_properties(rules):
    properties = ms.RulesSetProperties
    assert isinstance(rules, properties)
    assert rules.m_secRuleEngine == properties.RuleEngine.EnabledRuleEngine
    assert properties.ruleEngineStateString(rules.m_secRuleEngine) == 'Enabled'
    assert rules.m_pcreMatchLimit.m_set and rules.m_pcreMatchLimit.m_value == 1234
    assert rules.m_argumentsLimit.m_value == 77
    assert rules.m_responseBodyTypeToBeInspected.m_value == {'text/plain'}
    assert 'pass' in {a.m_name for actions in rules.m_defaultActions for a in actions}
    rules.m_secRuleEngine = properties.RuleEngine.DetectionOnlyRuleEngine
    rules.m_auditLog.setParts('ABZ')
    rules.m_debugLog.m_debugLevel = 3
    assert rules.m_debugLog.getDebugLogLevel() == 3

    target = properties()
    assert properties.mergeProperties(rules, target) == 1
    assert target.m_pcreMatchLimit.m_value == 1234


def test_detection_only_from_python(modsec, rules):
    rules.m_secRuleEngine = rules.RuleEngine.DetectionOnlyRuleEngine
    transaction = ms.Transaction(modsec, rules)
    transaction.processURI('/?q=<script', 'GET', '1.1')
    transaction.processRequestHeaders()
    transaction.processRequestBody()
    assert not transaction.intervention(ms.ModSecurityIntervention())


def test_rules_exceptions():
    rules = ms.RulesSet()
    assert rules.load('SecRuleRemoveByTag "foo"\nSecRuleRemoveByMsg "bar"\n'
                      'SecRuleUpdateActionById 9 "pass"') >= 0, rules.getParserError()
    assert rules.m_exceptions.m_remove_rule_by_tag == ['foo']
    assert rules.m_exceptions.m_remove_rule_by_msg == ['bar']
    (rule_id, action), = rules.m_exceptions.m_action_pos_update_target_by_id
    assert rule_id == 9 and action.m_name == 'pass'


def test_unicode_map():
    rules = ms.RulesSet()
    ms.ConfigUnicodeMap.loadConfig('examples/unicode.mapping', 20127, rules)
    table = rules.m_unicodeMapTable
    assert table.m_set and table.m_unicodeCodePage == 20127
    assert table.m_unicodeMapTable.at(0xff1c) == ord('<')
    with pytest.raises(RuntimeError):
        ms.ConfigUnicodeMap.loadConfig('missing', 20127, rules)


def test_audit_log_parts_are_static():
    audit_log = ms.audit_log.AuditLog
    parts = audit_log.addParts(0, 'B')
    assert parts == int(audit_log.AuditLogParts.BAuditLogPart)
    assert audit_log.removeParts(parts, 'B') == 0


def test_action_name():
    action = ms.actions.Action("msg:'hello'")
    assert (action.m_name, action.m_parser_payload) == ('msg', 'hello')


def test_rule_message_outlives_transaction(modsec, messages, rules):
    transaction = ms.Transaction(modsec, rules, 'my-id', None)
    transaction.processConnection('10.0.0.1', 1234, '10.0.0.2', 80)
    transaction.processURI('/?q=2', 'GET', '1.1')
    transaction.processRequestHeaders()
    transaction.processRequestBody()
    saved = transaction.m_rulesMessages + messages
    del transaction
    gc.collect()
    assert [m.m_id for m in saved] == ['my-id', 'my-id']
    assert [m.m_clientIpAddress for m in saved] == ['10.0.0.1', '10.0.0.1']


def test_action_overridden_in_python(rules, transaction):
    class MyAction(ms.actions.Action):
        def evaluate(self, rule, transaction, message=None):
            message.m_message = 'changed'
            return True

    rule = find_rule(rules, 2)
    message = ms.RuleMessage(rule, transaction)
    assert ms.actions.Action.evaluate(ms.actions.Action('x', 2), rule, transaction, message) in (True, False)
    assert MyAction('x').evaluate(rule, transaction, message)
    assert message.m_message == 'changed'
    assert ms.actions.Action('x', 1).action_kind == 1
