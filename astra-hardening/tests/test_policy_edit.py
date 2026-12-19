#!/usr/bin/env python3
"""Disposable fixtures only; no real /etc file is edited."""
import sys
import tempfile
import unittest
import os
import stat
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lib'))
import policy_edit as p

PASSWORD = '''# managed by PAM
password requisite pam_pwquality.so retry=3 minlen=8
password [success=1 default=ignore] pam_unix.so obscure use_authtok gost12_512
password requisite pam_deny.so
password required pam_permit.so
'''
AUTH = '''auth requisite pam_faillock.so preauth deny=3 unlock_time=600
 auth [success=1 default=bad] pam_unix.so
 auth required pam_faillock.so authfail deny=3 unlock_time=600
 auth sufficient pam_faillock.so authsucc deny=3 unlock_time=600
'''
SU = '''# su
 auth sufficient pam_rootok.so
 @include common-auth
 @include common-account
'''

class PolicyTests(unittest.TestCase):
    def test_history_insert_and_idempotence(self):
        self.assertFalse(p.history_read(PASSWORD)[0]); new=p.history_transform(PASSWORD)
        self.assertTrue(p.history_read(new)[0]); self.assertEqual(p.history_transform(new),new)
        self.assertIn('remember=4',new); self.assertIn('enforce_for_root',new)
        self.assertIn('pam_unix.so obscure use_authtok gost12_512',new)
    def test_history_updates_depth(self):
        new=p.history_transform(PASSWORD,3); self.assertFalse(p.history_read(new,4)[0]); self.assertTrue(p.history_read(p.history_transform(new,4),4)[0])
    def test_history_refuses_unrecognized_stack(self):
        for data in (PASSWORD.replace('requisite pam_pwquality','optional pam_pwquality'), PASSWORD.replace('use_authtok',''), '@include other\n'+PASSWORD, PASSWORD.replace('gost12_512','gost12_512 remember=4')):
            with self.assertRaises(p.PolicyError): p.history_transform(data)
    def test_quality_exact_options(self):
        new=p.quality_transform(PASSWORD); self.assertTrue(p.quality_read(new)[0]); self.assertIn('minlen=12',new); self.assertIn('usercheck=1',new)
        self.assertIn('gecoscheck=1',new); self.assertEqual(p.quality_transform(new),new)
    def test_quality_and_history_combined(self):
        new=p.history_transform(p.quality_transform(PASSWORD)); self.assertTrue(p.quality_read(new)[0] and p.history_read(new)[0])
    def test_lockout(self):
        self.assertFalse(p.lockout_read(AUTH,'deny')[0]); new=p.lockout_transform(AUTH)
        for key in ('deny','unlock_time','even_deny_root'): self.assertTrue(p.lockout_read(new,key)[0])
        self.assertEqual(new,p.lockout_transform(new)); self.assertIn('[success=1 default=bad]',new)
    def test_lockout_rejects_missing_or_individual(self):
        for data in ('auth required pam_unix.so\n',AUTH.replace('preauth','preauth per_user')):
            with self.assertRaises(p.PolicyError): p.lockout_transform(data)
    def test_reviewed_vendor_global_lockout(self):
        data=AUTH.replace('preauth deny','preauth per_user deny').replace('authfail deny','authfail per_user deny')
        # The fixture contains the exact vendor per_user option; default rejects migration.
        self.assertIn('per_user',data)
        with self.assertRaises(p.PolicyError): p.lockout_transform(data)
        new=p.lockout_transform(data,allow_global=True)
        self.assertNotIn('per_user',new)
        for k in ('deny','unlock_time','even_deny_root'): self.assertTrue(p.lockout_read(new,k)[0])
        self.assertEqual(p.lockout_transform(new,allow_global=True),new)
        self.assertIn('[success=1 default=bad]',new)
    def test_readonly_pam_plan(self):
        import subprocess, sys
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'common-password'; f.write_text(PASSWORD)
            before=f.read_bytes()
            for action, args in [('quality-plan',[]),('history-plan',['4'])]:
                r=subprocess.run([sys.executable,str(Path(p.__file__)),action,str(f),*args],capture_output=True,text=True)
                self.assertEqual(r.returncode,0,r.stderr)
                self.assertEqual(r.stdout.strip(),'ok')
                self.assertEqual(f.read_bytes(),before)
    def test_kv(self):
        old='# keep\nfoo = 1\nfoo=2\nbar = 3\n'; self.assertEqual(p.kv_read(old,'foo'),'duplicate')
        new=p.kv_transform(old,{'foo':'4'}); self.assertEqual(p.kv_read(new,'foo'),'4'); self.assertEqual(p.kv_read(new,'bar'),'3'); self.assertIn('# keep',new)
        self.assertEqual(new,p.kv_transform(new,{'foo':'4'}))
    def test_ssh_scope(self):
        old='Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nMatch User guest\n  MaxAuthTries 2\n'
        new=p.ssh_transform(old,{'Port':'2222','MaxAuthTries':'4'}); self.assertTrue(new.startswith('Port 2222\nMaxAuthTries 4\n')); self.assertIn('Match User guest\n  MaxAuthTries 2',new)
        self.assertNotIn('Port 22\n',new); self.assertEqual(p.ssh_transform(new,{'Port':'2222','MaxAuthTries':'4'}),new)
    def test_ssh_client(self):
        new=p.ssh_transform('Host example\n ServerAliveInterval 1\n',{'ServerAliveInterval':'15'},True); self.assertTrue(new.startswith('ServerAliveInterval 15\n')); self.assertIn('Host example\n ServerAliveInterval 1',new)
        self.assertEqual(p.ssh_effective_value('allowusers b\nallowusers a\n','AllowUsers'),'a b')
    def test_grub(self):
        old='GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT="quiet mitigations=auto,nosmt debugfs=no-mount"\n'
        new=p.grub_transform(old,'mitigations=auto'); self.assertIn('mitigations=auto"',new); self.assertNotIn('nosmt',new); self.assertIn('debugfs=no-mount',new)
        self.assertEqual(p.grub_transform(new,'mitigations=auto'),new)
        with self.assertRaises(p.PolicyError): p.grub_transform('GRUB_CMDLINE_LINUX_DEFAULT="$OTHER"\n','debugfs=off')
    def test_su(self):
        self.assertFalse(p.su_read(SU)); new=p.su_transform(SU); self.assertTrue(p.su_read(new)); self.assertEqual(p.su_transform(new),new)
        self.assertLess(new.index('pam_wheel.so'),new.index('@include common-auth'))
    def test_shell_blocks_and_limits(self):
        new=p.shell_block_transform('# profile\n','umask'); self.assertIn('umask 077',new); self.assertEqual(p.shell_block_transform(new,'umask'),new)
        with self.assertRaises(p.PolicyError): p.shell_block_transform('umask 022\n','umask')
        with self.assertRaises(p.PolicyError): p.shell_block_transform('TMOUT=60\n','tmout')
        self.assertIn('* hard maxlogins 1',p.limits_transform('# limits\n'))
        with self.assertRaises(p.PolicyError): p.limits_transform('user hard maxlogins 5\n')
    def test_atomic_preserves_metadata_and_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'pam'; f.write_text(PASSWORD); f.chmod(0o640); os.setxattr(f,'user.ahat-test',b'fixture')
            p.atomic_text(f,p.history_transform(PASSWORD)); self.assertTrue(p.history_read(f.read_text())[0]); self.assertEqual(stat.S_IMODE(f.stat().st_mode),0o640); self.assertEqual(os.getxattr(f,'user.ahat-test'),b'fixture')
            link=Path(d)/'link'; link.symlink_to(f)
            with self.assertRaises(p.PolicyError): p.atomic_text(link,'bad')
    def test_atomic_validation_failure_preserves_original(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'test'; f.write_text('before')
            def fail(_): raise p.PolicyError('fixture failure')
            with self.assertRaises(p.PolicyError): p.atomic_text(f,'after',fail)
            self.assertEqual(f.read_text(),'before'); self.assertEqual([x.name for x in Path(d).iterdir()],['test'])

if __name__=='__main__': unittest.main(verbosity=2)
