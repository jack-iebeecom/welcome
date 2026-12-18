"""Offline policy and rollback tests. No network, packages, keys or root required."""
import contextlib
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import install as vpn


def sample():
    p = vpn.policy('8.8.8.8', 6, '1.1.1.1,9.9.9.9,1.1.1.1', '8.8.8.0/24,9.9.9.9/32', 'operator')
    p['wan'] = 'ens34'
    return p


class GatewayTests(unittest.TestCase):
    def test_scope(self):
        p = sample()
        self.assertEqual(len(p['admins']), 2)
        for i in range(256):
            addr = ipaddress.IPv4Address(f'8.8.8.{i}')
            self.assertEqual(any(addr in ipaddress.ip_network(n) for n in p['mobile']), i != 8)
            self.assertTrue(any(addr in ipaddress.ip_network(n) for n in p['pc']))
        other = vpn.policy('8.8.4.4', 254, '1.1.1.1', '9.9.9.9/32', 'operator')
        self.assertIn('8.8.4.4/32', other['pc'])
        self.assertNotIn('8.8.4.4/32', other['mobile'])
        for args in [(0,'1.1.1.1','8.8.8.0/24'), (2,'1.1.1.1/24','8.8.8.0/24'),
                     (2,'1.1.1.1','0.0.0.0/0'), (2,'1.1.1.1','10.0.0.0/8')]:
            with self.assertRaises((vpn.Stop, ValueError)):
                vpn.policy('8.8.8.8', *args, 'operator')

    def test_four_separate_profiles(self):
        with patch.object(vpn, 'keypair', side_effect=[(f'mock-{i}', f'peer-{i}') for i in range(5)]):
            server, pub, peers, files = vpn.profiles(sample())
        self.assertEqual(set(peers.values()), {f'10.77.6.{n}/32' for n in [2,4,6,8]})
        self.assertEqual(server.count('[Peer]'), 4)
        self.assertNotIn('PostUp', server)
        self.assertEqual(len({s.splitlines()[1] for s in files.values()}), 4)
        for role, text in files.items():
            self.assertIn('PublicKey = ' + pub, text)
            self.assertEqual('0.0.0.0/0, ::/0' in text, role.endswith('-all'))
            self.assertEqual('DNS =' in text, role.endswith('-all'))
            self.assertIn('Endpoint = 8.8.8.8:51820', text)
            self.assertNotIn('mock-0', text)

    def test_ssh_transition_and_firewall(self):
        p = sample()
        for final in [False, True]:
            cfg, sock, users, ports = vpn.ssh_config(p, final)
            self.assertEqual(22 in ports, not final)
            self.assertIn('ListenStream=0.0.0.0:51216', sock)
            self.assertEqual('Port 22\n' in cfg, not final)
            self.assertEqual(users, ['operator@10.77.6.6/32','*@1.1.1.1/32','*@9.9.9.9/32'])
            nft = vpn.firewall(p, final)
            self.assertEqual('tcp dport 22 ' in nft, final)
            self.assertIn('ip saddr 10.77.6.6 ip daddr 8.8.8.8 tcp dport 51216 accept', nft)
            self.assertIn('ip saddr { 10.77.6.6, 10.77.6.8 } ip daddr @office accept', nft)
            self.assertIn('policy drop;', nft)
            self.assertIn('snat ip to 8.8.8.8', nft)
            self.assertNotIn('flush ruleset', nft)

    def test_login_must_belong_to_matching_session(self):
        ssh = 'users:(("sshd-session",pid=12,fd=4))'
        for pid, user, passed in [('7','operator',False),('12','nobody',False),('12','operator',True)]:
            tree = f'12 1 ? root sshd-session\n15 {pid} pts/1 {user} bash'
            with patch.object(vpn, 'run', side_effect=[ssh, tree]):
                self.assertEqual(vpn.authenticated('operator'), passed)

    def test_recovery_once_and_no_action_after_commit(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            d = Path(tmp)
            for field in ['BASE','FIRE','SSH','SOCKET','CLIENT','WG','UNIT','ORDER','HELPER']:
                stack.enter_context(patch.object(vpn, field, d / field))
            stack.enter_context(patch.object(vpn,'guarded',return_value=contextlib.nullcontext()))
            stack.enter_context(patch.object(vpn,'listener',return_value=True))
            stack.enter_context(patch.object(vpn,'note'))
            restart = stack.enter_context(patch.object(vpn,'restart_ssh'))
            cmd = stack.enter_context(patch.object(vpn,'run'))
            (d / 'state.json').write_text(json.dumps(dict(socket=True,nft_enabled=False)))
            (d / 'nft.before').write_text('baseline')
            for path in [vpn.BASE, vpn.FIRE, vpn.WG, vpn.SSH, vpn.SOCKET, vpn.UNIT, vpn.ORDER, vpn.HELPER]:
                path.write_text('staged')
            vpn.CLIENT.mkdir()
            (vpn.CLIENT / 'pc-all.conf').write_text('sample')
            vpn.restore(d)
            cmd.assert_not_called()
            (d / 'pending').touch()
            vpn.restore(d)
            vpn.restore(d)
            restart.assert_called_once_with(True)
            self.assertEqual(vpn.BASE.read_text(),'baseline')
            self.assertFalse(vpn.WG.exists())
            self.assertFalse(vpn.CLIENT.exists())
            self.assertTrue((d/'restored').exists())
            self.assertTrue(all('flush' not in args.args for args in cmd.call_args_list))


if __name__ == '__main__':
    unittest.main()
