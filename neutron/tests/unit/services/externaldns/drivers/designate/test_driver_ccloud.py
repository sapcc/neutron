# Copyright 2025 SAP SE
# All rights reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.
#

from unittest import mock

from designateclient import exceptions as d_exc
from designateclient.v2.base import DesignateList
from neutron_lib.exceptions import dns as dns_exc
from oslo_config import cfg

from neutron.tests.unit.extensions.test_l3\
    import L3NatDBFloatingIpTestCaseWithDNS
from neutron.tests.unit.extensions.test_l3\
    import L3TestExtensionManagerWithDNS

from neutron.services.externaldns.drivers.designate import driver_ccloud

from .test_driver import TestDesignateDriver

POOL_ID = 'f3d6d4a1-1c1e-4bb4-8f3a-5d8a7e2c9b10'
FIP_ADDRESS = '10.220.6.250'
FIP_PTR_ZONE = '6.220.10.in-addr.arpa.'


class L3NatDBFloatingIpTestCaseWithDNSCcloud(L3NatDBFloatingIpTestCaseWithDNS):
    """Unit tests for floating ip with external DNS integration"""

    fmt = 'json'
    DNS_NAME = 'test'
    DNS_DOMAIN = 'test-domain.org.'
    PUBLIC_CIDR = '11.0.0.0/24'
    PRIVATE_CIDR = '10.0.0.0/24'
    mock_client = mock.MagicMock()
    mock_admin_client = mock.MagicMock()
    MOCK_PATH = ('neutron.services.externaldns.drivers.'
                 'designate.driver_ccloud.get_clients')
    mock_config = {'return_value': (mock_client, mock_admin_client)}
    _extension_drivers = ['dns']

    def setUp(self):
        ext_mgr = L3TestExtensionManagerWithDNS()
        plugin = 'neutron.plugins.ml2.plugin.Ml2Plugin'
        cfg.CONF.set_override('extension_drivers',
                              self._extension_drivers,
                              group='ml2')
        super(L3NatDBFloatingIpTestCaseWithDNS, self).setUp(
            plugin=plugin, ext_mgr=ext_mgr)
        cfg.CONF.set_override('external_dns_driver', 'designate_ccloud')
        self.mock_client.reset_mock()
        self.mock_admin_client.reset_mock()

    def _assert_recordset_created(self, floating_ip_address, floating_ip_id):
        # The recordsets.create function should be called with:
        # dns_domain, dns_name, 'A', ip_address ('A' for IPv4, 'AAAA' for IPv6)
        self.mock_client.recordsets.create.assert_called_with(
            self.DNS_DOMAIN,
            self.DNS_NAME,
            'A',
            [floating_ip_address]
        )
        self.mock_client.floatingips.set.assert_called_with(
            f"{None}:{floating_ip_id}",
            f"{self.DNS_NAME}.{self.DNS_DOMAIN}")

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_create(self, mock_args):
        with self._create_floatingip_with_dns():
            pass
        self.mock_client.recordsets.create.assert_not_called()
        self.mock_client.floatingips.set.assert_not_called()
        self.mock_admin_client.recordsets.create.assert_not_called()
        self.mock_client.floatingips.set.assert_not_called()

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_create_with_flip_dns(self, mock_args):
        with self._create_floatingip_with_dns(
                flip_dns_domain=self.DNS_DOMAIN,
                flip_dns_name=self.DNS_NAME) as flip:
            floatingip = flip
        self._assert_recordset_created(floatingip['floating_ip_address'],
                                       floatingip["id"])
        self.assertEqual(self.DNS_DOMAIN, floatingip['dns_domain'])
        self.assertEqual(self.DNS_NAME, floatingip['dns_name'])

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_create_with_flip_dns_ptr_zone_pool(self, mock_args):
        # With a PTR zone pool configured, the reverse zone of the floating
        # IP is created in that pool before Designate is asked to set the PTR.
        cfg.CONF.set_override('ptr_zone_pool_id', 'pool-1', group='designate')
        self.mock_admin_client.zones.list.return_value = []
        self.addCleanup(self.mock_admin_client.zones.list.reset_mock,
                        return_value=True)
        with self._create_floatingip_with_dns(
                flip_dns_domain=self.DNS_DOMAIN,
                flip_dns_name=self.DNS_NAME) as flip:
            floatingip = flip
        _in_addr_name, in_addr_zone_name = self._get_in_addr(
            floatingip['floating_ip_address'])
        self.mock_admin_client.zones.create.assert_called_once_with(
            in_addr_zone_name, email=mock.ANY, description=mock.ANY,
            attributes={'pool_id': 'pool-1'})
        self._assert_recordset_created(floatingip['floating_ip_address'],
                                       floatingip["id"])

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_create_with_net_port_dns(self, mock_args):
        cfg.CONF.set_override('dns_domain', self.DNS_DOMAIN)
        with self._create_floatingip_with_dns(net_dns_domain=self.DNS_DOMAIN,
                                              port_dns_name=self.DNS_NAME,
                                              assoc_port=True) as flip:
            floatingip = flip
        self._assert_recordset_created(floatingip['floating_ip_address'],
                                       floatingip["id"])

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_create_with_flip_and_net_port_dns(self, mock_args):
        # If both network+port and the floating ip have dns domain and
        # dns name, floating ip's information should take priority
        cfg.CONF.set_override('dns_domain', self.DNS_DOMAIN)
        with self._create_floatingip_with_dns(net_dns_domain='junkdomain.org.',
                                              port_dns_name='junk',
                                              flip_dns_domain=self.DNS_DOMAIN,
                                              flip_dns_name=self.DNS_NAME,
                                              assoc_port=True) as flip:
            floatingip = flip
        # External DNS service should have been called with floating ip's
        # dns information, not the network+port's dns information
        self._assert_recordset_created(floatingip['floating_ip_address'],
                                       floatingip["id"])

        self.assertEqual(self.DNS_DOMAIN, floatingip['dns_domain'])
        self.assertEqual(self.DNS_NAME, floatingip['dns_name'])

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_associate_port(self, mock_args):
        with self._create_floatingip_with_dns_on_update():
            pass
        self.mock_client.recordsets.create.assert_not_called()
        self.mock_client.floatingips.set.assert_not_called()
        self.mock_admin_client.recordsets.create.assert_not_called()
        self.mock_client.floatingips.set.assert_not_called()

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_associate_port_with_flip_dns(self, mock_args):
        with self._create_floatingip_with_dns_on_update(
                flip_dns_domain=self.DNS_DOMAIN,
                flip_dns_name=self.DNS_NAME) as flip:
            floatingip = flip
        self._assert_recordset_created(floatingip['floating_ip_address'],
                                       floatingip["id"])
        self.assertEqual(self.DNS_DOMAIN, floatingip['dns_domain'])
        self.assertEqual(self.DNS_NAME, floatingip['dns_name'])

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_associate_port_with_net_port_dns(self, mock_args):
        cfg.CONF.set_override('dns_domain', self.DNS_DOMAIN)
        with self._create_floatingip_with_dns_on_update(
                net_dns_domain=self.DNS_DOMAIN,
                port_dns_name=self.DNS_NAME) as flip:
            floatingip = flip
        self._assert_recordset_created(floatingip['floating_ip_address'],
                                       floatingip["id"])

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_associate_port_with_flip_and_net_port_dns(self,
                                                                  mock_args):
        # If both network+port and the floating ip have dns domain and
        # dns name, floating ip's information should take priority
        cfg.CONF.set_override('dns_domain', self.DNS_DOMAIN)
        with self._create_floatingip_with_dns_on_update(
                net_dns_domain='junkdomain.org.',
                port_dns_name='junk',
                flip_dns_domain=self.DNS_DOMAIN,
                flip_dns_name=self.DNS_NAME) as flip:
            floatingip = flip
        self._assert_recordset_created(floatingip['floating_ip_address'],
                                       floatingip["id"])
        self.assertEqual(self.DNS_DOMAIN, floatingip['dns_domain'])
        self.assertEqual(self.DNS_NAME, floatingip['dns_name'])

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_disassociate_port(self, mock_args):
        cfg.CONF.set_override('dns_domain', self.DNS_DOMAIN)
        with self._create_floatingip_with_dns(net_dns_domain=self.DNS_DOMAIN,
                port_dns_name=self.DNS_NAME, assoc_port=True) as flip:
            fake_recordset = {'id': '',
                    'records': [flip['floating_ip_address']]}
            # This method is called during recordset deletion, which
            # will fail unless the list function call returns something like
            # this fake value
            self.mock_client.recordsets.list.return_value = ([fake_recordset])
            # Port gets disassociated if port_id is not in the request body
            data = {'floatingip': {}}
            req = self.new_update_request('floatingips', data, flip['id'])
            res = req.get_response(self._api_for_resource('floatingip'))
        floatingip = self.deserialize(self.fmt, res)['floatingip']
        flip_port_id = floatingip['port_id']
        self.assertEqual(200, res.status_code)
        self.assertIsNone(flip_port_id)
        in_addr_name, in_addr_zone_name = self._get_in_addr(
            floatingip['floating_ip_address'])
        self.mock_client.recordsets.delete.assert_called_with(
            self.DNS_DOMAIN, '')
        self.mock_admin_client.recordsets.delete.assert_called_with(
            in_addr_zone_name, in_addr_name)

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_delete(self, mock_args):
        cfg.CONF.set_override('dns_domain', self.DNS_DOMAIN)
        with self._create_floatingip_with_dns(
                flip_dns_domain=self.DNS_DOMAIN,
                flip_dns_name=self.DNS_NAME) as flip:
            floatingip = flip
            # This method is called during recordset deletion, which will
            # fail unless the list function call returns something like
            # this fake value
            fake_recordset = {'id': '',
                              'records': [floatingip['floating_ip_address']]}
            self.mock_client.recordsets.list.return_value = [fake_recordset]
        in_addr_name, in_addr_zone_name = self._get_in_addr(
                floatingip['floating_ip_address'])
        self.mock_client.recordsets.delete.assert_called_with(
                self.DNS_DOMAIN, '')
        self.mock_admin_client.recordsets.delete.assert_called_with(
                in_addr_zone_name, in_addr_name)

    @mock.patch(MOCK_PATH, **mock_config)
    def test_floatingip_no_PTR_record(self, mock_args):
        cfg.CONF.set_override('dns_domain', self.DNS_DOMAIN)

        # Disabling this option should stop the admin client from creating
        # PTR records. So set this option and make sure the admin client
        # wasn't called to create any records
        cfg.CONF.set_override('allow_reverse_dns_lookup', False,
                              group='designate')

        with self._create_floatingip_with_dns(
                flip_dns_domain=self.DNS_DOMAIN,
                flip_dns_name=self.DNS_NAME
        ) as flip:
            floatingip = flip

        self.mock_client.recordsets.create.assert_called_with(
            self.DNS_DOMAIN, self.DNS_NAME, 'A',
            [floatingip['floating_ip_address']]
        )
        self.mock_admin_client.recordsets.create.assert_not_called()
        self.mock_client.floatingips.set.assert_not_called()
        self.assertEqual(self.DNS_DOMAIN, floatingip['dns_domain'])
        self.assertEqual(self.DNS_NAME, floatingip['dns_name'])


class _PaginatedList(DesignateList):
    """A DesignateList carrying a 'next' link, as the client returns it."""

    def __init__(self, items, next_page=False, next_link_criterion=None):
        super().__init__(items)
        self.next_page = next_page
        self.next_link_criterion = next_link_criterion or {}


class TestCCloudDesignateDriver(TestDesignateDriver):
    def setUp(self):
        # skip our parents setup and call its parent instead:
        super(TestDesignateDriver, self).setUp()
        self.context = mock.Mock()
        self.context.project_id = 'tenant-1'
        self.context.is_admin = False
        self.client = mock.Mock()
        self.admin_client = mock.Mock()
        self.all_projects_client = mock.Mock()
        self.fallback_client = mock.Mock()
        mock.patch.object(driver_ccloud, 'get_clients', return_value=(
            self.client, self.admin_client)).start()
        mock.patch.object(driver_ccloud, 'get_all_projects_client',
                          return_value=self.all_projects_client).start()
        mock.patch.object(
            driver_ccloud, 'get_all_projects_edit_managed_client',
            return_value=(self.client, self.fallback_client)).start()
        self.driver = driver_ccloud.DesignateCcloud()

    def test_create_record_set_duplicate_recordset(self):
        # The Ccloud driver updates on conflict instead of raising,
        # in contrast to the default driver. The existing recordset is
        # looked up by name and type and updated by id.
        self.client.recordsets.create.side_effect = d_exc.Conflict
        self.client.recordsets.list.return_value = [
            {'id': 'rs-a', 'zone_id': 'zone-1', 'type': 'A',
             'records': ['192.168.0.9']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.create_record_set(self.context, 'example.test.',
                                      'test', ['192.168.0.10'])

        self.client.recordsets.list.assert_called_once_with(
            'example.test.',
            criterion={'name': 'test.example.test.', 'type': 'A'},
            limit='max')
        self.client.recordsets.update.assert_called_once_with(
            'zone-1', 'rs-a', {'records': ['192.168.0.10']})

    def test_create_record_set_conflict_with_other_types_on_name(self):
        # The name already carries an A and an AAAA recordset, e.g. a
        # dual-stack port published under the same hostname. Updating by
        # name is ambiguous there (designateclient raises NoUniqueMatch and
        # Neutron answers 500); only the recordset of the conflicting type
        # may be updated, addressed by id.
        existing = {
            'A': [{'id': 'rs-a', 'zone_id': 'zone-1', 'type': 'A',
                   'records': ['10.0.0.5']}],
            'AAAA': [{'id': 'rs-aaaa', 'zone_id': 'zone-1', 'type': 'AAAA',
                      'records': ['2001:db8::5']}],
        }
        self.client.recordsets.create.side_effect = d_exc.Conflict
        self.client.recordsets.list.side_effect = (
            lambda zone, criterion=None, limit=None:
            existing[criterion['type']])
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.create_record_set(self.context, 'example.test.',
                                      'test', ['192.168.0.10'])

        self.client.recordsets.update.assert_called_once_with(
            'zone-1', 'rs-a', {'records': ['192.168.0.10']})

    def test_create_record_set_conflict_does_not_skip_other_type(self):
        # A conflict on the A recordset must neither skip creating the AAAA
        # recordset nor write IPv6 addresses into the A recordset.
        self.client.recordsets.create.side_effect = [d_exc.Conflict, None]
        self.client.recordsets.list.return_value = [
            {'id': 'rs-a', 'zone_id': 'zone-1', 'type': 'A',
             'records': ['10.0.0.5']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.create_record_set(
            self.context, 'example.test.', 'test',
            ['192.168.0.10', '2001:db8:0:1::1'])

        self.client.recordsets.create.assert_has_calls([
            mock.call('example.test.', 'test', 'A', ['192.168.0.10']),
            mock.call('example.test.', 'test', 'AAAA', ['2001:db8:0:1::1']),
        ])
        self.client.recordsets.update.assert_called_once_with(
            'zone-1', 'rs-a', {'records': ['192.168.0.10']})

    def test_create_record_set_ambiguous_zone(self):
        # A zone name resolving to more than one zone must surface as a DNS
        # error Neutron handles, not as a designateclient exception (500).
        self.client.recordsets.create.side_effect = d_exc.NoUniqueMatch

        self.assertRaises(
            dns_exc.DNSDomainNotFound,
            self.driver.create_record_set, self.context, 'example.test.',
            'test', ['192.168.0.10'])

    def test_create_new_zone_in_ptr_zone_pool(self):
        # Designate cannot choose between several eligible pools by itself,
        # so the configured pool is passed along when a PTR zone is created.
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        self.admin_client.recordsets.create.side_effect = [
            d_exc.NotFound, None, d_exc.NotFound, None
        ]

        self.driver.create_record_set(
            self.context, 'example.test.', 'test',
            ['192.168.0.10', '2001:db8:0:1::1'])

        self.admin_client.zones.create.assert_has_calls([
            mock.call(
                '0.168.192.in-addr.arpa.', email='admin@example.test',
                description='An in-addr.arpa. zone for reverse lookups set up '
                            'by Neutron.',
                attributes={'pool_id': POOL_ID}),
            mock.call(
                '0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.0.0.0.0.8.b.d.0.1.0.'
                '0.2.ip6.arpa.',
                email='admin@example.test',
                description='An ip6.arpa. zone for reverse lookups set up by '
                            'Neutron.',
                attributes={'pool_id': POOL_ID}),
        ])
        self.assertEqual(4, self.admin_client.recordsets.create.call_count)

    def _create_fip_record_set(self, address=FIP_ADDRESS):
        cfg.CONF.set_override('region_name', 'region-1', group='designate')
        self.driver.create_record_set(self.context, 'example.test.', 'test',
                                      [address], fip_id='fip-1')

    def test_create_fip_record_set_without_ptr_zone_pool(self):
        # Unchanged default: Designate creates a missing reverse zone itself.
        self._create_fip_record_set()

        self.fallback_client.zones.list.assert_not_called()
        self.admin_client.zones.create.assert_not_called()
        self.client.floatingips.set.assert_called_once_with(
            'region-1:fip-1', 'test.example.test.')

    def test_create_fip_record_set_creates_ptr_zone_in_pool(self):
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        self.fallback_client.zones.list.return_value = []
        calls = mock.Mock()
        calls.attach_mock(self.admin_client.zones.create, 'create_zone')
        calls.attach_mock(self.client.floatingips.set, 'set_ptr')

        self._create_fip_record_set()

        # the zone may exist in any project, so the lookup covers them all
        self.fallback_client.zones.list.assert_called_once_with(
            criterion={'name': FIP_PTR_ZONE})
        # the zone has to exist before Designate sets the PTR record
        self.assertEqual([
            mock.call.create_zone(
                FIP_PTR_ZONE, email='admin@example.test',
                description='An in-addr.arpa. zone for reverse lookups set up '
                            'by Neutron.',
                attributes={'pool_id': POOL_ID}),
            mock.call.set_ptr('region-1:fip-1', 'test.example.test.'),
        ], calls.mock_calls)

    def test_create_fip_record_set_uses_ptr_zone_email(self):
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        cfg.CONF.set_override('ptr_zone_email', 'ptr@example.test',
                              group='designate')
        self.fallback_client.zones.list.return_value = []

        self._create_fip_record_set()

        self.admin_client.zones.create.assert_called_once_with(
            FIP_PTR_ZONE, email='ptr@example.test', description=mock.ANY,
            attributes={'pool_id': POOL_ID})

    def test_create_fip_record_set_ptr_zone_is_designates_slash_24(self):
        # Designate looks the zone up by the name it derives from the
        # address, which is always the /24, so the prefix size configured for
        # Neutron's own PTR zones must not change it.
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        cfg.CONF.set_override('ipv4_ptr_zone_prefix_size', 16,
                              group='designate')
        self.fallback_client.zones.list.return_value = []

        self._create_fip_record_set()

        self.fallback_client.zones.list.assert_called_once_with(
            criterion={'name': FIP_PTR_ZONE})
        self.assertEqual(
            FIP_PTR_ZONE, self.admin_client.zones.create.call_args[0][0])

    def test_create_fip_record_set_ptr_zone_exists(self):
        # A zone of that name in any project and pool is the one Designate
        # will use; creating another one in our pool would make the name
        # ambiguous for Designate.
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-1', 'name': FIP_PTR_ZONE, 'project_id': 'tenant-2',
             'pool_id': 'other-pool'},
        ]

        self._create_fip_record_set()

        self.admin_client.zones.create.assert_not_called()
        self.client.floatingips.set.assert_called_once_with(
            'region-1:fip-1', 'test.example.test.')

    def test_create_fip_record_set_ptr_zone_created_concurrently(self):
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        self.fallback_client.zones.list.return_value = []
        self.admin_client.zones.create.side_effect = d_exc.Conflict

        self._create_fip_record_set()

        self.admin_client.zones.create.assert_called_once()
        self.client.floatingips.set.assert_called_once_with(
            'region-1:fip-1', 'test.example.test.')

    def test_create_fip_record_set_ptr_zone_over_quota(self):
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        self.fallback_client.zones.list.return_value = []
        self.admin_client.zones.create.side_effect = d_exc.OverQuota

        self.assertRaises(dns_exc.ExternalDNSOverQuota,
                          self._create_fip_record_set)
        self.client.floatingips.set.assert_not_called()

    def test_create_fip_record_set_ptr_zone_lookup_forbidden(self):
        # Without knowing whether the zone exists somewhere, none is created;
        # setting the PTR is still left to Designate.
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        self.fallback_client.zones.list.side_effect = d_exc.Forbidden

        self._create_fip_record_set()

        self.admin_client.zones.create.assert_not_called()
        self.client.floatingips.set.assert_called_once_with(
            'region-1:fip-1', 'test.example.test.')

    def test_create_fip_record_set_no_ptr_zone_for_ipv6(self):
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')

        self._create_fip_record_set(address='2001:db8:0:1::1')

        self.fallback_client.zones.list.assert_not_called()
        self.admin_client.zones.create.assert_not_called()
        self.client.floatingips.set.assert_called_once_with(
            'region-1:fip-1', 'test.example.test.')

    def test_create_fip_record_set_without_reverse_dns(self):
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        cfg.CONF.set_override('allow_reverse_dns_lookup', False,
                              group='designate')

        self._create_fip_record_set()

        self.fallback_client.zones.list.assert_not_called()
        self.admin_client.zones.create.assert_not_called()
        self.client.floatingips.set.assert_not_called()

    def test_create_record_set_existing_ptr_zone_in_pool_untouched(self):
        # Only missing PTR zones are created; the pool is not checked or
        # changed for existing ones.
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')

        self.driver.create_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.admin_client.zones.create.assert_not_called()
        self.admin_client.recordsets.create.assert_called_once_with(
            '0.168.192.in-addr.arpa.', '10.0.168.192.in-addr.arpa.', 'PTR',
            ['test.example.test.'])

    def _assert_ptr_skipped_on_multiple_pools(self, error):
        self.admin_client.recordsets.create.side_effect = d_exc.NotFound
        self.admin_client.zones.create.side_effect = error

        with mock.patch.object(driver_ccloud.LOG, 'error') as log_error:
            self.driver.create_record_set(
                self.context, 'example.test.', 'test', ['192.168.0.10'])

        log_error.assert_called_once()
        self.admin_client.zones.create.assert_called_once()
        self.admin_client.recordsets.create.assert_called_once()

    def test_create_record_set_ptr_zone_multiple_pools_found(self):
        self._assert_ptr_skipped_on_multiple_pools(
            d_exc.Unknown(type='multiple_pools_found'))

    def test_create_record_set_ptr_zone_multiple_pools_found_bad_request(self):
        self._assert_ptr_skipped_on_multiple_pools(
            d_exc.BadRequest(type='multiple_pools_found'))

    def test_create_record_set_ptr_zone_other_error_raised(self):
        self.admin_client.recordsets.create.side_effect = d_exc.NotFound
        self.admin_client.zones.create.side_effect = d_exc.Unknown(
            type='unknown')

        self.assertRaises(
            d_exc.Unknown, self.driver.create_record_set, self.context,
            'example.test.', 'test', ['192.168.0.10'])

    def test_create_fip_record_set_ptr_zone_multiple_pools_found(self):
        cfg.CONF.set_override('ptr_zone_pool_id', POOL_ID, group='designate')
        self.fallback_client.zones.list.return_value = []
        self.admin_client.zones.create.side_effect = d_exc.Unknown(
            type='multiple_pools_found')

        self._create_fip_record_set()

        self.client.floatingips.set.assert_called_once_with(
            'region-1:fip-1', 'test.example.test.')

    def test_delete_record_set_ambiguous_zone_uses_scoped_fallback(self):
        # If the zone name is ambiguous for the caller, the cleanup goes
        # through the scoped fallback, which works on zone ids and only
        # touches zones the caller may use.
        self.client.recordsets.list.side_effect = d_exc.NoUniqueMatch
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-1', 'name': 'example.test.',
             'project_id': 'tenant-1'},
            {'id': 'zone-2', 'name': 'example.test.',
             'project_id': 'tenant-2'},
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-1', 123)

    def test_delete_record_set_owner_path(self):
        # User's own client sees the zone: delete via that client, no fallback.
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.client.recordsets.delete.assert_called_once_with(
            'example.test.', 123)
        self.fallback_client.recordsets.delete.assert_not_called()

    def test_delete_record_set_zone_not_found(self):
        # Neither the user nor the fallback can find the zone -> no-op, no
        # exception.
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.return_value = []
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_not_called()
        self.fallback_client.recordsets.update.assert_not_called()

    def test_delete_record_set_fallback_own_zone(self):
        # User can't see the zone via regular client (e.g. managed record),
        # but the zone belongs to their project -> fallback deletes it.
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-1', 'name': 'example.test.',
             'project_id': 'tenant-1'},
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-1', 123)

    def test_delete_record_set_fallback_admin_cross_project(self):
        # Privileged (admin) caller may clean a zone owned by another project
        # (admin-initiated cross-project FIP delete).
        self.context.is_admin = True
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-other', 'name': 'example.test.',
             'project_id': 'tenant-2'},
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-other', 123)

    def test_delete_record_set_fallback_rejects_foreign_zone(self):
        # SECURITY: a regular (non-admin) user must NOT be able to delete
        # records in a zone owned by another project, even when reusing the
        # same base domain and the same floating IP.
        self.context.is_admin = False
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-victim', 'name': 'example.test.',
             'project_id': 'tenant-victim'},
        ]
        # Even if the recordset/IP would match, nothing must be deleted.
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_not_called()
        self.fallback_client.recordsets.update.assert_not_called()

    def test_delete_record_set_fallback_shared_zone(self):
        # A zone owned by another project but shared with ours is usable by
        # us, so its records must still be cleaned up.
        self.context.is_admin = False
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-shared', 'name': 'example.test.',
             'project_id': 'tenant-owner', 'shared': True},
        ]
        # the caller's own credentials can fetch the zone, which is only
        # possible if it has been shared with their project
        self.client.zones.get.return_value = {'id': 'zone-shared'}
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-shared', 123)

    def test_delete_record_set_fallback_shared_with_other_project(self):
        # SECURITY: a zone shared with a *different* project must not be
        # cleaned by us.
        self.context.is_admin = False
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-shared', 'name': 'example.test.',
             'project_id': 'tenant-owner', 'shared': True},
        ]
        # shared, but not with us: our own credentials cannot fetch the zone
        self.client.zones.get.side_effect = d_exc.NotFound
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_not_called()
        self.fallback_client.recordsets.update.assert_not_called()

    def test_delete_record_set_keeps_other_round_robin_records(self):
        # A hostname may carry several floating IPs (DNS round robin).
        # Removing one of them must only drop that address, not the whole
        # recordset.
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10', '192.168.0.11']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.client.recordsets.update.assert_called_once_with(
            'example.test.', 123, {'records': ['192.168.0.11']})
        self.client.recordsets.delete.assert_not_called()

    def test_delete_record_set_dual_stack(self):
        # A dual-stack port passes both addresses, while the A and AAAA
        # recordsets each hold only one of them; both must be deleted.
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
            {'id': 456, 'records': ['2001:db8:0:1::1']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test',
            ['192.168.0.10', '2001:db8:0:1::1'])

        self.client.recordsets.delete.assert_has_calls([
            mock.call('example.test.', 123),
            mock.call('example.test.', 456),
        ])

    def test_delete_record_set_normalizes_ipv6(self):
        # Designate may return an IPv6 address in a different textual form
        # than the one Neutron passes in.
        self.client.recordsets.list.return_value = [
            {'id': 456,
             'records': ['2001:0db8:0000:0001:0000:0000:0000:0001']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['2001:db8:0:1::1'])

        self.client.recordsets.delete.assert_called_once_with(
            'example.test.', 456)

    def test_delete_record_set_fallback_skips_non_matching_ip(self):
        # Within an owned zone, only the recordset whose records match the
        # IPs being removed is deleted.
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-1', 'name': 'example.test.',
             'project_id': 'tenant-1'},
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
            {'id': 999, 'records': ['10.9.9.9']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-1', 123)

    def test_delete_record_set_with_reverse_dns(self):
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
            {'id': 456, 'records': ['2001:db8:0:1::1']},
        ]

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test',
            ['192.168.0.10', '2001:db8:0:1::1'])

        # forward deletion via the owner client (zone found on first try)
        self.client.recordsets.delete.assert_has_calls([
            mock.call('example.test.', 123),
            mock.call('example.test.', 456),
        ])
        # PTR deletion via the all-projects/edit-managed client
        self.fallback_client.recordsets.delete.assert_has_calls([
            mock.call('0.168.192.in-addr.arpa.', '10.0.168.192.in-addr.arpa.'),
            mock.call(
                '0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.0.0.0.0.8.b.d.0.1.0.'
                '0.2.ip6.arpa.',
                '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.0.0.0.0.8.b.d.0.'
                '1.0.0.2.ip6.arpa.'),
        ])

    def test_delete_record_set_uses_max_limit(self):
        # Designate returns only default_limit_v2 (20) items unless a limit is
        # given; limit='max' raises that to max_limit_v2 (1000) so a single
        # request is normally enough.
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.assertEqual(1, self.client.recordsets.list.call_count)
        self.assertEqual(
            'max', self.client.recordsets.list.call_args[1]['limit'])

    def test_delete_record_set_follows_recordset_pagination(self):
        # Even with limit='max' a collection can exceed max_limit_v2, and the
        # client does not follow the 'next' link by itself, so the driver has
        # to do it or it would silently miss records.
        page1 = _PaginatedList(
            [{'id': 123, 'records': ['10.0.0.1']}],
            next_page=True, next_link_criterion={'marker': '123'})
        page2 = _PaginatedList([{'id': 456, 'records': ['192.168.0.10']}])
        self.client.recordsets.list.side_effect = [page1, page2]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        # the match only exists on the second page
        self.client.recordsets.delete.assert_called_once_with(
            'example.test.', 456)
        self.assertEqual(2, self.client.recordsets.list.call_count)
        # the marker from the 'next' link must be carried over
        self.assertEqual(
            {'name': 'test.example.test.', 'marker': '123'},
            self.client.recordsets.list.call_args_list[1][1]['criterion'])

    def test_delete_record_set_follows_zone_pagination(self):
        self.client.recordsets.list.side_effect = d_exc.NotFound
        self.fallback_client.zones.list.side_effect = [
            _PaginatedList(
                [{'id': 'zone-other', 'name': 'example.test.',
                  'project_id': 'tenant-2'}],
                next_page=True, next_link_criterion={'marker': 'zone-other'}),
            _PaginatedList(
                [{'id': 'zone-1', 'name': 'example.test.',
                  'project_id': 'tenant-1'}]),
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        # our zone is only on the second page; the foreign one is skipped
        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-1', 123)

    def test_delete_record_set_retries_when_caller_forbidden(self):
        # A zone shared into the caller's project: they may list the records
        # but not delete them (not the owner, and the record is managed).
        # Neutron still has to clean up what it created, otherwise an A record
        # is left pointing at an address that gets reallocated.
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        self.client.recordsets.delete.side_effect = d_exc.Forbidden
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-shared', 'name': 'example.test.',
             'project_id': 'tenant-owner', 'shared': True},
        ]
        self.client.zones.get.return_value = {'id': 'zone-shared'}
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        # the caller was tried first ...
        self.client.recordsets.delete.assert_called_once_with(
            'example.test.', 123)
        # ... then the DNS service user, addressing the zone by id
        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-shared', 123)

    def test_delete_record_set_retries_on_managed_record(self):
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        self.client.recordsets.delete.side_effect = d_exc.BadRequest
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-1', 'name': 'example.test.',
             'project_id': 'tenant-1'},
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_called_once_with(
            'zone-1', 123)

    def test_delete_record_set_retry_keeps_round_robin(self):
        # The retry must preserve the partial-update semantics.
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10', '192.168.0.11']},
        ]
        self.client.recordsets.update.side_effect = d_exc.Forbidden
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-1', 'name': 'example.test.',
             'project_id': 'tenant-1'},
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10', '192.168.0.11']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.update.assert_called_once_with(
            'zone-1', 123, {'records': ['192.168.0.11']})
        self.fallback_client.recordsets.delete.assert_not_called()

    def test_delete_record_set_no_retry_for_readonly_cloud_role(self):
        self.context.is_admin = False
        self.client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        self.client.recordsets.delete.side_effect = d_exc.Forbidden
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-victim', 'name': 'example.test.',
             'project_id': 'tenant-victim'},
        ]
        # the caller's own credentials cannot fetch the zone
        self.client.zones.get.side_effect = d_exc.NotFound
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_not_called()
        self.fallback_client.recordsets.update.assert_not_called()

    def test_delete_record_set_no_escalation_for_foreign_zone(self):
        self.context.is_admin = False
        self.client.recordsets.list.side_effect = d_exc.Forbidden
        self.fallback_client.zones.list.return_value = [
            {'id': 'zone-victim', 'name': 'example.test.',
             'project_id': 'tenant-victim'},
        ]
        self.fallback_client.recordsets.list.return_value = [
            {'id': 123, 'records': ['192.168.0.10']},
        ]
        cfg.CONF.set_override(
            'allow_reverse_dns_lookup', False, group='designate')

        self.driver.delete_record_set(
            self.context, 'example.test.', 'test', ['192.168.0.10'])

        self.fallback_client.recordsets.delete.assert_not_called()
        self.fallback_client.recordsets.update.assert_not_called()
