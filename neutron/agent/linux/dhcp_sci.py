# Copyright 2026 SAP SE
# All Rights Reserved.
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
import io
import ipaddress
import logging
import os
import pathlib
import shutil
import signal
import socket

import netaddr
from neutron_lib.utils import file as file_utils
from oslo_utils import strutils

from neutron._i18n import _
from neutron.agent.linux.dhcp import DhcpLocalProcess
from neutron.agent.linux.dhcp import Dnsmasq
from neutron.agent.linux.dhcp import SIGTERM_TIMEOUT
from neutron.agent.linux import external_process
from neutron.common.sci_netconfig import SCINetworkSettings
from neutron.common import utils as common_utils

LOG = logging.getLogger(__name__)


class FixedProcessManager(external_process.ProcessManager):
    """Locally fixed version of ProcessManager."""

    def disable(self, sig='9', get_stop_command=None, delete_pid_file=True):
        # TODO(mutax): this is a bug upstream and needs fixing:
        #              https://bugs.launchpad.net/neutron/+bug/2163415
        #
        # If get_stop_command is not None, upstream code will always remove
        # the pidfile, which totally breaks unbound reloading.
        # This bug is triggered, because we are setting get_stop_command,
        # and upstream code then does not set sig, so it remains at 9, which
        # triggers the deletion of the pidfile in upstream code.
        if self.active and get_stop_command and sig == '9':
            sig = None
        super().disable(
                sig=sig,
                get_stop_command=get_stop_command,
                delete_pid_file=delete_pid_file)


class ProcessWrapper:
    """Generic Wrapper for a process spawned in a network namespace
    of a neutron network.

    Subclass this for your specific use case.
    """

    # After preflight checks are executed, we set this to True
    # so they only run once. Every child class will get its own class variable.
    _preflight_check_done = False

    def __init__(self, conf, network, net_conf_dir,
                 process_monitor, process_uuid):

        # process_uuid is either the network uuid or a combination of
        # the segmentation_id (if set) and uuid.
        # See neutron/agent/linux/dhcp.py:
        # "%s/%s" % (self.segment.segmentation_id, self.network.id)

        self.conf = conf
        self.network = network

        settings_dict = getattr(self.network, 'sci_config', None)
        self._sci_netconfig = SCINetworkSettings.model_validate(settings_dict)
        self._process_monitor = process_monitor
        self._process_uuid = process_uuid
        self._network_conf_dir = net_conf_dir
        self._pidfile: str | None = None
        self._run_preflight_check()

    def _run_preflight_check(self):
        """Run the preflight check if necessary.

        This wrapper splits the control logic and the actual test,
        so child classed only need to implement _preflight_check.
        """
        if not self.__class__._preflight_check_done:
            self._preflight_check()
            self.__class__._preflight_check_done = True

    def _preflight_check(self):
        """Check if required external binaries and config files are present.

        We want to ensure that the binaries for the external process are
        installed and additional files like configurations are present in
        the image. Can also be used to implement version checks.

        Sub classes implementing this method should raise RuntimeError on
        fatal errors.

        Because the driver class will be instantiated for every call, we
        cache the fact that this was executed in a classvariable and
        do not call this method directly.
        """

    @property
    def service_name(self):
        """Return the name of the process in the processlist.

        Used by default to build pid filenames, do not use spaces, etc.
        """
        raise NotImplementedError()

    @property
    def pidfile(self) -> str:
        if not self._pidfile:
            self._pidfile = self.get_conf_file_name(f'{self.service_name}.pid')
        return self._pidfile

    def get_conf_file_name(self, kind):
        """Returns the file name for a given kind of config file specific for
        the network namespace. Copied from upstream.
        """
        return str(pathlib.Path(self._network_conf_dir) / kind)

    def _get_process_manager(self, cmd_callback=None,
                             cmd_reload_callback=None):
        # need to return the fixed version, also we need to set
        # the service name and pidfile, etc.
        return FixedProcessManager(
                conf=self.conf,
                uuid=self._process_uuid,
                namespace=self.network.namespace,
                service=self.service_name,
                default_cmd_callback=cmd_callback,
                custom_reload_callback=cmd_reload_callback,
                pid_file=self.pidfile,
                run_as_root=True)

    def _spawn_or_reload(self, reload_with_HUP):
        """Spawns or reloads a process for the network."""
        pm = self._get_process_manager(
                cmd_callback=self._build_cmdline_callback,
                cmd_reload_callback=self._reload_callback,
        )

        # We only reload if we are active, else we spawn via upstream code.
        # If we are active and a reload callback is set, first try to reload
        # via this callback, instead of spawning a process in the namespace
        # or sending a signal. We fall back to the upstream code if the
        # callback returns False, indicating it was not successful or is
        # not implemented.
        if pm.active and self.reload(allocations_only=True):
            # do the ensure_active as pm does in enable():
            common_utils.wait_until_true(lambda: pm.active)
        else:
            pm.enable(reload_cfg=reload_with_HUP, ensure_active=True)

        self._process_monitor.register(uuid=pm.uuid,
                                       service_name=self.service_name,
                                       monitored_process=pm)

    def disable(self, block=False):
        pm = self._get_process_manager()
        self._process_monitor.unregister(pm.uuid, self.service_name)
        pm.disable(sig=str(int(signal.SIGTERM)))
        if block:
            try:
                common_utils.wait_until_true(lambda: not pm.active,
                                             timeout=SIGTERM_TIMEOUT)
            except common_utils.WaitTimeout:
                LOG.warning('%s process %s did not finish after SIGTERM '
                            'signal in %s seconds, sending SIGKILL signal',
                            self.service_name, pm.pid, SIGTERM_TIMEOUT)
                pm.disable(sig=str(int(signal.SIGKILL)))
                common_utils.wait_until_true(lambda: not self.active)

    @property
    def active(self):
        return self._get_process_manager().active

    def _build_cmdline_callback(self, pid_file) -> list[str]:
        raise NotImplementedError()

    def _reload_callback(self) -> list[str] | None:
        """Returns a shell command to make the process reload its config.

        Returns a shell command to be run in the namespace to make the
        service reload its config. Uses a signal if None is returned.
        Only called if self.reload() returns False.
        """
        return None

    def _output_config_files(self):
        """Generate all configuration files for the process."""

    def reload(self, allocations_only=False) -> bool:
        """Called when the process should reload its configuration.

        This is directly executed, and can be used instead of calling
        a binary in the namespace or sending a signal.

        allocations_only is True when the process should only reload
        host allocations / IP adress mappings and not the whole config.
        This can be used to preserve the DNS cache.

        When this method returns False, we fallback to upstream code
        which uses the external command if specified or SIGHUP to reload.
        """
        return False


class WrapUnbound(ProcessWrapper):

    _hostname = socket.gethostname()

    def __init__(self, conf, network,
                 net_conf_dir, process_monitor, process_uuid,
                 ):

        super().__init__(conf, network,
                         net_conf_dir, process_monitor, process_uuid)

        self._has_dns_forwarders = None

    @property
    def service_name(self):
        return "unbound"

    @property
    def _control_socket_path(self):

        cdir = self.conf.SCI.unbound_controldir
        if cdir and pathlib.Path(cdir).is_dir():
            return f"{cdir}/unbound.{self.network.id}.sock"

        return self.get_conf_file_name('unbound.socket')

    def _preflight_check(self):
        """Validate if all required binaries and template/config file are
        available before starting.
        """

        socket_dir = self.conf.SCI.unbound_controldir
        if socket_dir and not pathlib.Path(socket_dir).is_dir():
            raise RuntimeError(f"unbound socket directory {socket_dir} "
                               f"does not exist")

        # It would be nice (and a little more secure) to not rely on the PATH
        # to find unbound and unbound-control, but then the rootwrap config
        # has to match the path as well, or our preflight would be happy but
        # the execution would fail later. Lets do what upstream is doing.

        missing = []
        for cmd in ('unbound', 'unbound-control'):
            if not shutil.which(cmd):
                missing.append(cmd)

        if missing:
            raise RuntimeError(_('Missing command(s) in PATH: %s')
                               % ", ".join(missing))

        base_cfg_path = self.conf.SCI.unbound_common_config_file
        if not os.path.exists(base_cfg_path):
            msg = _("Base unbound config not found: '%s'") % base_cfg_path
            raise RuntimeError(msg)

    def _build_cmdline_callback(self, pid_file):
        cmd = [
               'unbound',
               '-c', str(self.get_conf_file_name('unbound.conf'))
              ]
        return cmd

    def _reload_callback(self):
        """Returns a (shell) command to execute when unbound should reload.

        We are reloading unbound via control socket command, this method
        is only used should that fail. We have to provide a callback or
        upstream code will send a signal (which would kill unbound).
        """
        cmd = [
               'unbound-control',
               '-c', str(self.get_conf_file_name('unbound.conf')),
               'reload'
              ]
        return cmd

    def _output_config_files(self, iter_hosts_cb=None):
        self._output_unbound_rpz_file(iter_hosts_cb)
        self._output_unbound_config_file()

    def _send_cmd(self, cmd, expected='ok'):
        """Send a command to unbound and check reply."""

        try:
            ret = self._send_unbound_ctrl(cmd)
            if ret:
                ret = ret.decode().strip()
            if ret == expected:
                return True
            LOG.warning("unbound control socket command %s failed. "
                     "Answer: '%s'", cmd, ret[:128])
        except (OSError, ValueError) as e:
            LOG.warning("unbound control socket command %s failed. "
                     "Exception: %s", cmd, e)
        return False

    def reload(self, allocations_only: bool = False) -> bool:
        """Make unbound reload its configuration.

        Newer unbound versions also support fast_reload, preserving
        cache contents. Unfortunately not the one currently packaged.

        Uses the control socket to communicate with unbound directly,
        instead of spawning unbound-control in the namespace.
        """
        if allocations_only:
            return self.reload_rpz()

        return self._send_cmd('reload')

    def reload_rpz(self):
        """Reload RPZ only, keeping cache and statistics."""

        cmd = f'auth_zone_reload {self._rpz_name()}'
        return self._send_cmd(cmd)

    @property
    def has_dns_forwarders(self) -> bool:
        """Returns True if forwarders are configured.

        Used to configure unbound for local recursion or forwarding.
        """
        if self._has_dns_forwarders is None:
            self._has_dns_forwarders = bool(self._get_net_dns_upstreams())
        return self._has_dns_forwarders

    def _get_net_dns_upstreams(self):
        """Returns the (custom) DNS servers for this network"""

        dns_servers = self.conf.dnsmasq_dns_servers

        if hasattr(self.network, 'dns_custom_upstreams'):
            # Do some input validation on the data we got via rpc call, to
            # avoid unbound not starting - worst case is we have no dns
            # if all servers are wrong. Should not happen as we are doing
            # validation on the server side as well.
            dns_servers = []
            for server in self.network.dns_custom_upstreams:
                try:
                    dns_servers.append(ipaddress.ip_address(server).compressed)
                except ValueError:
                    LOG.error('Invalid DNS server "%s" for network %s',
                              server, self.network.id)

        # check for the new config on the network and apply if present
        return self._sci_netconfig.get_dns_custom_upstreams(dns_servers)

    def _send_unbound_ctrl(self, cmd, limit=1024, timeout=30,
                           limit_fatal=False
                           ) -> bytes:
        """Send a command to unbound via control socket and read up to
        `limit` bytes of response with timeout.

        If limit is 0, no limit will be enforced.

        Raises ValueError if limit_fatal is True and more data is received.
        Raises OSError on failure with communication.
        """

        buf = b""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            try:
                spath = str(self._control_socket_path)
                client.connect(spath)
                command = f"UBCT1 {cmd}\n"
                client.send(command.encode())
                while x := client.recv(min(limit, 1024)):
                    buf += x
                    if limit and len(buf) > limit:
                        if limit_fatal:
                            msg = _("Limit exceeded reading from unbound "
                                    "(%s): %d > %d") % (spath, len(buf), limit)
                            raise ValueError(msg)
                        LOG.warning("Limit exceeded reading from "
                                    "unbound (%s): %d > %d",
                                    spath, len(buf), limit)
                        break
                return buf
            except (OSError, TimeoutError) as e:
                LOG.warning("Error accessing unbound control socket %s - %s",
                            self._control_socket_path, str(e))
                raise

    def _rpz_name(self):
        # We are free to choose a value, but we would like to keep it
        # inside the local dns tree and avoid collisions with existing
        # domain names.
        if self.conf.dns_domain:
            dns_domain = self.conf.dns_domain.strip('.')
            return f"{self.network.id}.rpz.{dns_domain}."
        return f"{self.network.id}.rpz.invalid."

    @staticmethod
    def _add_unbound_section(buf: io.StringIO, section_name: str,
                             settings: dict[str, str | int | list[str | int]]):
        """Write a section with key-value pairs to unbound config in buf.

        If value is a list, the key will be repeated for every item.
        """
        buf.write(f'\n{section_name}:\n')

        for key, value in settings.items():

            if not isinstance(value, (int, str, list)):
                raise TypeError(_("Value '%s' of key '%s' in section '%s' "
                                  "must be an int, str or a list")
                                % (value, key, section_name))

            if not isinstance(value, list):
                value = [value]

            buf.writelines(f'    {key}: {item}\n' for item in value)

    def _output_unbound_config_file(self):
        """Write the unbound config file for the network namespace."""

        scicfg = self.conf.SCI
        buf = io.StringIO()

        # include our static base config
        buf.write('include-toplevel: '
                  f'"{scicfg.unbound_common_config_file}"\n\n')

        settings = {'pidfile': self.pidfile, }


        if scicfg.unbound_logdir:
            settings['logfile'] = (f'{scicfg.unbound_logdir}/'
                                   f'unbound-{self.network.id}.log')

        if self.has_dns_forwarders:
            # when upstreams are configured, we want to forward queries
            # for private and special use prefixes, referred to as AS112
            # by unbound. Also we do not want to check DNSSEC for those PTR
            settings['unblock-lan-zones'] = 'yes'
            settings['insecure-lan-zones'] = 'yes'

            # time to live for entries in the host cache incl roundtrip timing
            # this is important when our upstreams are briefly unavailable.
            # they are in our own infra, so we assume they usually are up
            # again quickly. Caveat: when networks have no connectivity this
            # value needs to be chosen carefully, a too low value can consume
            # all CPU.
            settings['infra-host-ttl'] = scicfg.unbound_infra_ttl_fwd

            # allow keep probing hosts that were marked down
            if scicfg.unbound_keep_probing_fwd:
                settings['infra-keep-probing'] = 'yes'

            # allow limiting the number of retries on our upstreams, mitigating
            # issues where the network has no outside connectivity,
            # requests pile up and unbound consumes 100% CPU.
            settings['outbound-msg-retry'] = \
                scicfg.unbound_msg_retry_fwd

            # the jostle timeout applies "when unbound is very busy"
            # and allows discarding requests taking too long so
            # new requests coming in are not starved.
            # our default is identical to unbound at 200
            settings['jostle-timeout'] = scicfg.unbound_jostle_fwd

        else:
            # allow noticing working upstreams faster, default: 900
            settings['infra-host-ttl'] = '120'

        self._add_unbound_section(buf, 'server', settings)

        self._unbound_cfg_add_upstreams(buf)
        self._unbound_cfg_add_control(buf)
        self._unbound_cfg_add_rpzcfg(buf)
        self._unbound_cfg_add_dnstap(buf)

        unbound_cfg = self.get_conf_file_name('unbound.conf')
        file_utils.replace_file(unbound_cfg, buf.getvalue())
        return unbound_cfg

    def _unbound_cfg_add_control(self, buf):
        """Add control socket configuration to unbound to allow
        reloading and metrics collection.
        """

        self._add_unbound_section(buf, 'remote-control', {
            'control-enable': 'yes',
            'control-interface': str(self._control_socket_path),
        })

    def _unbound_cfg_add_rpzcfg(self, buf):
        """Add RPZ config to provide all local DNS names and PTR from the
        network via unbound
        """

        zonefile = self.get_conf_file_name('unbound-rpz.zone')
        rpz_name = self._rpz_name()
        self._add_unbound_section(buf, 'rpz', {
            'name': rpz_name,
            'zonefile': str(zonefile),
        })

    def _unbound_cfg_add_dnstap(self, buf):
        """Add dnstap configuration to unbound, if enabled."""

        # enable dnstap if the legacy ednslogging config option
        # is True in the configuration or if the new one in the
        # SCI section is present and set.
        # Then the legacy custom network-specific setting
        # is applied, if present, and finally the new
        # sci-netconfig object is evaluated.

        # TODO(mutax): remove legacy setting after migration to new version:
        dnstap_enabled = self.conf.edns_client_fingerprint
        if self.conf.SCI.dnstap_enabled:
            dnstap_enabled = True

        # TODO(mutax): remove legacy setting after migration to new version:
        if hasattr(self.network, 'dns_ednslogging_enabled'):
            dnstap_enabled = strutils.bool_from_string(
                    self.network.dns_ednslogging_enabled,
                    default=dnstap_enabled  # no change if None
            )

        # check for the new config on the network and apply if present
        dnstap_enabled = self._sci_netconfig.get_dns_query_logging(
                dnstap_enabled)

        # only add dnstap config if enabled
        if dnstap_enabled:
            identity = (f"{self.network.id}.{self.network.project_id}."
                        f"{self._hostname}")

            if suffix := self.conf.SCI.dnstap_suffix:
                identity += f".{suffix}"

            dnstap_socket = self.conf.SCI.dnstap_socket

            self._add_unbound_section(buf, 'dnstap', {
                'dnstap-enable': 'yes',
                'dnstap-socket-path': dnstap_socket,
                'dnstap-send-identity': 'yes',
                'dnstap-identity': identity,
                'dnstap-send-version': 'no',
                'dnstap-log-client-query-messages': 'yes',
                'dnstap-log-client-response-messages': 'yes'
            })

    def _unbound_cfg_add_upstreams(self, buf):
        """If the network has custom upstreams set, we will use them instead
        of the defaults from configuration.
        """

        dns_servers = self._get_net_dns_upstreams()

        if not dns_servers:
            # No custom upstreams configured, rely on recursive resolution
            # via root-hints from base config.
            LOG.debug('No DNS upstreams configured for network %s, '
                      'using recursive resolution', self.network.id)
            return

        # when forwarders are set, we also forward all as112 zones, see the
        # server settings section
        self._add_unbound_section(buf, 'forward-zone', {
            'name': '.',
            'forward-addr': dns_servers,
        })

    def _output_unbound_rpz_file(self, iter_hosts_cb=None):
        """Write the RPZ file containing the local hostname to IP mappings and
        PTR records.
        """
        buf = io.StringIO()
        buf.write(f'$ORIGIN {self._rpz_name()}\n')

        if iter_hosts_cb:
            # if no iterator is given the file will be empty but still valid,
            # so unbound can start.
            ttl = self.conf.SCI.unbound_rpz_ttl
            for _port, alloc, _hostname, fqdn, _no_dhcp, _no_opts, _tag \
                    in iter_hosts_cb():
                if alloc:
                    addr = netaddr.IPAddress(alloc.ip_address)
                    # for RPZ we need to end in the ORIGIN, so remove '.'
                    fqdn = fqdn.rstrip('.')
                    if addr.version == 4:
                        buf.write(f'{fqdn} {ttl} A    {addr}\n')
                    elif addr.version == 6:
                        buf.write(f'{fqdn} {ttl} AAAA {addr}\n')
                    # for the PTR we need the dot back. note: this also ensures
                    # that always exactly one dot is here.
                    buf.write(f'{addr.reverse_dns.rstrip(".")} {ttl}'
                              f' PTR {fqdn}.\n')

        unbound_rpz = self.get_conf_file_name('unbound-rpz.zone')
        file_utils.replace_file(unbound_rpz, buf.getvalue())
        return unbound_rpz

    def spawn_process(self, iter_hosts_cb):
        self._output_config_files(iter_hosts_cb=iter_hosts_cb)
        self._spawn_or_reload(reload_with_HUP=False)

    def reload_allocations(self, iter_hosts_cb):
        self._output_config_files(iter_hosts_cb=iter_hosts_cb)
        self._spawn_or_reload(reload_with_HUP=True)

    def disable(self, block=False):
        super().disable(block=block)
        # try removing the socket if its left, to prevent
        # metrics collector trying to connect
        p = pathlib.Path(self._control_socket_path)
        if p.is_socket():
            try:
                p.unlink()
            except OSError:
                pass


class DnsmasqWithoutDNS(Dnsmasq):
    """Modified Dnsmasq dhcp driver to not provide DNS service,
    only DHCP.
    """

    def iter_hosts(self, *args, **kwargs):
        # We require this to be public accessible, because we do not want
        # to copy existing code over from Dnsmasq to the unbound wrapper
        return self._iter_hosts(*args, **kwargs)

    def _output_addn_hosts_file(self):
        # We do not want to create an addn host file for dnsmasq.
        pass

    def _build_cmdline_callback(self, pid_file):
        """Returns commandline to spawn dnsmasq without DNS.

        DNS related arguments are removed and DNS is disabled
        by setting the port to 0, as documented in the manpage.
        """
        cmd = super()._build_cmdline_callback(pid_file)
        new_cmd = [arg for arg in cmd if not arg.startswith('--addn-hosts=')]
        new_cmd.append('--port=0')
        return new_cmd


class UnboundDnsmasq(DhcpLocalProcess):
    """Custom dhcp driver that disables DNS in dnsmasq and instead configures
    unbound in each namespace.
    """
    _dnsmasq_cls = DnsmasqWithoutDNS

    def __init__(self, conf, network, process_monitor, version=None,
                 plugin=None, segment=None):

        # Note: This class gets instantiated for every driver call

        super().__init__(conf, network, process_monitor,
                         version, plugin, segment)

        self._dnsmasq = self._dnsmasq_cls(conf, network, process_monitor,
                                          version, plugin, segment)

        self._unbound = WrapUnbound(conf=self.conf,
                                    net_conf_dir=self.network_conf_dir,
                                    network=network,
                                    process_monitor=process_monitor,
                                    process_uuid=self._get_process_uuid()
                                    )

    @classmethod
    def check_version(cls):
        cls._dnsmasq_cls.check_version()

    @classmethod
    def existing_dhcp_networks(cls, conf):
        return cls._dnsmasq_cls.existing_dhcp_networks(conf)

    @classmethod
    def get_isolated_subnets(cls, network):
        return cls._dnsmasq_cls.get_isolated_subnets(network)

    @classmethod
    def should_enable_metadata(cls, conf, network):
        return cls._dnsmasq_cls.should_enable_metadata(conf, network)

    def spawn_process(self):
        self._dnsmasq.spawn_process()
        # we do not want to copy the logic from dnsmasq, so use the existing
        # method to get the hostnames and IPs:
        self._unbound.spawn_process(iter_hosts_cb=self._dnsmasq.iter_hosts)

    def reload_allocations(self):
        self._dnsmasq.reload_allocations()
        # we do not want to copy the logic from dnsmasq, so use the existing
        # method to get the hostnames and IPs:
        self._unbound.reload_allocations(
                iter_hosts_cb=self._dnsmasq.iter_hosts)

    def disable(self, retain_port=False, block=False, **kwargs):
        """Disable DHCP for this network by killing the local processes.

        We stop unbound first, then invoke disable on dnsmasq which also
        does some cleaning.
        """
        self._unbound.disable(block=block)
        # now call the parent method, so the config gets removed...
        self._dnsmasq.disable(retain_port=retain_port,
                              block=block, **kwargs)
