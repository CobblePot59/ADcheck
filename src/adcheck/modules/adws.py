"""ADWS to msldap compatibility layer: converts SOAPy results into the shapes msldap returns."""

from base64 import b64decode
from datetime import datetime, timedelta, timezone
from uuid import UUID

try:
    from src.adws import ADWSConnect, KerberosAuth, NTLMAuth
    from src.soap_templates import NAMESPACES as ADWS_NAMESPACES
    from src.ad_dns_manager_adws import add_dns_record_adws, remove_dns_record_adws, get_rootdse_contexts
    from winacl.dtyp.sid import SID
    ADWS_AVAILABLE = True
    ADWS_IMPORT_ERROR = None
except ImportError as _e:
    ADWS_AVAILABLE = False
    ADWS_IMPORT_ERROR = _e


# ADWS returns every attribute as XML text (base64 for binary syntaxes); msldap returns
# richly-typed Python values (datetime, int, canonical SID strings, raw bytes for security
# descriptors, ...) that the rest of ADcheck relies on. The helpers below recreate that
# shape from the ADWS XML so both backends are interchangeable from main.py's point of view.
_ADWS_XSI_TYPE = '{http://www.w3.org/2001/XMLSchema-instance}type'
_ADWS_FILETIME_ATTRS = {
    'accountExpires', 'lastLogoff', 'badPasswordTime', 'lastLogon',
    'pwdLastSet', 'lastLogonTimestamp', 'lockoutTime',
}
_ADWS_ALWAYS_LIST_ATTRS = {
    'memberOf', 'servicePrincipalName', 'msDS-AllowedToDelegateTo',
    'msDS-PSOAppliesTo', 'altSecurityIdentities',
}
_ADWS_INT_SYNTAXES = {'Integer', 'Enumeration', 'LargeInteger'}


def _adws_coerce_value(attr_name, syntax, value_elem):
    text = value_elem.text
    if text is None:
        return None
    xsi_type = value_elem.attrib.get(_ADWS_XSI_TYPE)

    if xsi_type == 'xsd:base64Binary':
        raw = b64decode(text)
        if syntax == 'SidString' or attr_name == 'objectSid':
            return str(SID.from_bytes(raw))
        if attr_name == 'objectGUID':
            return str(UUID(bytes_le=raw)).upper()
        return raw

    if xsi_type == 'xsd:boolean':
        return text.strip().lower() == 'true'

    if attr_name in _ADWS_FILETIME_ATTRS:
        ticks = int(text)
        if ticks <= 0 or ticks >= 0x7FFFFFFFFFFFFFFF:
            return datetime(1601, 1, 1, tzinfo=timezone.utc)
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks / 10)

    if syntax in _ADWS_INT_SYNTAXES:
        return int(text)

    return text


def parse_items(et, pull_client):
    objects = []
    for item in pull_client._iter_response_objects(et):
        obj = {}
        for part in list(item):
            values = part.findall('./ad:value', namespaces=ADWS_NAMESPACES)
            if not values:
                continue
            attr_name = pull_client._get_tag_name(part)
            syntax = part.attrib.get('LdapSyntax')
            coerced = [_adws_coerce_value(attr_name, syntax, value) for value in values]
            obj[attr_name] = coerced if (len(coerced) > 1 or attr_name in _ADWS_ALWAYS_LIST_ATTRS) else coerced[0]
        if obj:
            objects.append(obj)
    return objects


class _ADWSObject:
    """Attribute-style accessor mirroring the small objects msldap returns
    (get_ADobjects() itself returns plain dicts on both backends)."""

    def __init__(self, attrs):
        self._attrs = attrs

    def __getattr__(self, name):
        return self._attrs.get(name)


class MsldapClient:
    """Mimics the subset of msldap's client API, backed by ADWS queries through
    the owning ADWSClient's get_ADobjects()."""

    def __init__(self, adws_client):
        self._adws = adws_client

    def get_server_info(self):
        return self._adws._server_info

    async def _first(self, **kwargs):
        try:
            results = await self._adws.get_ADobjects(**kwargs)
        except Exception as e:
            return (None, e)
        return (_ADWSObject(results[0]), None) if results else (None, None)

    async def get_ad_info(self):
        return await self._first(custom_filter='(objectClass=domain)', custom_attributes=['objectSid'])

    async def get_dn_for_objectsid(self, sid):
        obj, err = await self._first(custom_filter=f'(objectSid={sid})', custom_attributes=['distinguishedName'])
        return (obj.distinguishedName if obj else None, err)

    async def get_user_by_dn(self, dn):
        return await self._first(custom_base_dn=dn, custom_filter='(objectClass=*)')

    async def get_group_by_dn(self, dn):
        return await self._first(custom_base_dn=dn, custom_filter='(objectClass=*)')

    async def get_user(self, username):
        return await self._first(custom_filter=f'(sAMAccountName={username})')

    async def get_group_members(self, group_dn):
        obj, err = await self._first(custom_base_dn=group_dn, custom_filter='(objectClass=*)', custom_attributes=['member'])
        if err or not obj or not obj.member:
            return
        for member_dn in ([obj.member] if isinstance(obj.member, str) else obj.member):
            yield await self._first(custom_base_dn=member_dn, custom_filter='(objectClass=*)', custom_attributes=['sAMAccountName'])
