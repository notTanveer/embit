"""Top level miniscript must be sane, as in BIP 379 and Bitcoin Core

Every accept and reject below was checked against Bitcoin Core's
getdescriptorinfo.
"""

import sys
import time
from binascii import hexlify
from unittest import TestCase, skipIf
from embit.ec import PrivateKey
from embit.descriptor import Descriptor
from embit.descriptor.arguments import Key, Number
from embit.descriptor.errors import DescriptorError
from embit.descriptor.miniscript import AndV, Miniscript, MultiA, Older, OrD, OrI, Pk, V


def key(i):
    secret = bytes(30) + bytes([(i + 1) >> 8, (i + 1) & 255])
    return hexlify(PrivateKey(secret).get_public_key().sec()).decode()


KEYS = [key(i) for i in range(121)]
INTERNAL = key(1000)
H32 = "00" * 32
H20 = "11" * 20


def wsh(ms):
    return Descriptor.from_string("wsh(%s)" % ms)


def tr(ms):
    return Descriptor.from_string("tr(%s,%s)" % (INTERNAL, ms))


# Nesting stays under 65 levels, the most MicroPython 1.11 parses (#137)


def hash_chain(n, end, older=False):
    # and_v(v:sha256(H),...end): 4 ops and 1 witness item per v:sha256,
    # plus 2 ops for a v:older(2) if older
    if older:
        end = "and_v(v:older(2),%s)" % end
    for _ in range(n):
        end = "and_v(v:sha256(%s),%s)" % (H32, end)
    return end


def multi_chain(last_k):
    # four v:multi(20,...) of 21 witness items each, then multi(last_k,...)
    def multi(i, k):
        return "multi(%d,%s)" % (k, ",".join(KEYS[20 * i : 20 * i + 20]))

    ms = multi(4, last_k)
    for i in range(3, -1, -1):
        ms = "and_v(v:%s,%s)" % (multi(i, 20), ms)
    return ms


def pad(ms, n):
    # add exactly n bytes of and_v(v:...) in front of ms
    while n:
        if n >= 42:
            # v:sha256 is 39 bytes
            n, ms = n - 39, "and_v(v:sha256(%s),%s)" % (H32, ms)
        elif n % 3 == 0 or n > 5:
            n, ms = n - 3, "and_v(v:older(1),%s)" % ms
        else:
            # v:older(17) is 4 bytes, v:older(128) is 5
            n, ms = 0, "and_v(v:older(%d),%s)" % (17 if n == 4 else 128, ms)
    return ms


class MiniscriptSanityTest(TestCase):
    def assert_rejected(self, ms, contexts=(wsh, tr)):
        for ctx in contexts:
            with self.assertRaises(DescriptorError, msg="%s(%s)" % (ctx.__name__, ms)):
                ctx(ms)

    def assert_accepted(self, ms, contexts=(wsh, tr)):
        for ctx in contexts:
            ctx(ms)

    def test_needs_signature(self):
        for ms in ["u:1", "1", "older(10)", "sha256(%s)" % H32, "ripemd160(%s)" % H20]:
            self.assert_rejected(ms)
            self.assert_rejected(
                ms, [lambda ms: Descriptor.from_string("sh(wsh(%s))" % ms)]
            )
        self.assert_accepted("pk(%s)" % KEYS[0])
        self.assert_accepted("and_v(v:pk(%s),older(10))" % KEYS[0])

    def test_satisfiable(self):
        for ms in ["u:0", "jjdv:0", "0", "and_v(v:pk(%s),0)" % KEYS[0]]:
            self.assert_rejected(ms)
        # a dissatisfied 0 branch is fine
        self.assert_accepted("or_d(pk(%s),0)" % KEYS[0])

    def test_malleable(self):
        a, b = KEYS[:2]
        for ms in [
            "and_b(pk(%s),s:or_d(ndv:older(1),1))" % a,
            "and_v(v:pk(%s),or_d(sha256(%s),pk(%s)))" % (a, H32, b),
        ]:
            self.assert_rejected(ms)
        self.assert_accepted("and_v(v:pk(%s),or_d(pk(%s),sha256(%s)))" % (a, b, H32))

    def test_timelock_mix(self):
        a, b = KEYS[:2]
        for ms in [
            "and_v(v:after(1),and_v(v:after(500000000),pk(%s)))" % a,
            "and_v(v:older(1),and_v(v:older(4194304),pk(%s)))" % a,
            "thresh(2,pk(%s),s:pk(%s),sln:after(1),sln:after(500000000))" % (a, b),
        ]:
            self.assert_rejected(ms)
        # mixing in different branches, or absolute with relative, is fine
        for ms in [
            "or_i(and_v(v:after(1),pk(%s)),and_v(v:after(500000000),pk(%s)))" % (a, b),
            "and_v(v:after(1),and_v(v:older(4194304),pk(%s)))" % a,
            "and_v(v:after(499999999),pk(%s))" % a,
            "and_v(v:older(4194303),pk(%s))" % a,
        ]:
            self.assert_accepted(ms)

    def test_ops_limit(self):
        """201 non-push opcodes in P2WSH, no limit in tapscript"""
        pk = "pk(%s)" % KEYS[0]
        pkh = "pkh(%s)" % KEYS[0]
        multi = "multi(1,%s)" % ",".join(KEYS[100:120])
        self.assert_accepted(hash_chain(50, pk))  # 201
        self.assert_accepted(hash_chain(49, pkh))  # 200
        self.assert_accepted(hash_chain(45, multi), [wsh])  # 201 with 20 keys
        self.assert_rejected(hash_chain(49, pkh, True), [wsh])  # 202
        self.assert_rejected(hash_chain(50, pkh), [wsh])  # 204
        self.assert_rejected(hash_chain(45, multi, True), [wsh])  # 203 with 20 keys
        self.assert_accepted(hash_chain(49, pkh, True), [tr])
        self.assert_accepted(hash_chain(50, pkh), [tr])

    def test_p2wsh_stack_limit(self):
        """100 witness items in P2WSH"""
        wsh(multi_chain(15))
        with self.assertRaises(DescriptorError):
            wsh(multi_chain(16))

    def test_tapscript_stack_limit(self):
        """1000 stack items while executing tapscript"""

        def thresh(n):
            subs = ["s:pk(%s)" % KEYS[i % len(KEYS)] for i in range(1, n)]
            return "thresh(1,pk(%s),%s)" % (KEYS[0], ",".join(subs))

        # built in code, the parser rejects the repeated keys
        Miniscript.from_string(thresh(999), taproot=True).verify_sane()
        with self.assertRaises(DescriptorError):
            Miniscript.from_string(thresh(1000), taproot=True).verify_sane()
        # P2WSH has no exec limit, the 201 ops one comes first
        with self.assertRaises(DescriptorError):
            Miniscript.from_string(thresh(999)).verify_sane()

    def test_p2wsh_script_size(self):
        multis = [
            "multi(1,%s)" % ",".join(KEYS[20 * i : 20 * i + 20]) for i in range(5)
        ]
        base = "or_i(or_i(%s,%s),or_i(%s,or_i(%s,%s)))" % tuple(multis)
        size = len(Miniscript.from_string(base).compile())
        ok, too_big = pad(base, 3600 - size), pad(base, 3601 - size)
        self.assertEqual(len(Miniscript.from_string(ok).compile()), 3600)
        self.assertEqual(len(Miniscript.from_string(too_big).compile()), 3601)
        wsh(ok)
        with self.assertRaises(DescriptorError):
            wsh(too_big)

    @skipIf(sys.implementation.name == "micropython", "330kB script")
    def test_tapscript_script_size(self):
        """329482 bytes, Core's bound from the max standard tx weight"""
        # parsing 9688 keys is slow, so build the tree from objects
        k = Key.from_string(KEYS[0], taproot=True)

        def tree(leaves):
            if len(leaves) == 1:
                return leaves[0]
            h = len(leaves) // 2
            return OrI(tree(leaves[:h]), tree(leaves[h:]), taproot=True)

        def padded(ms, n):
            # same padding as pad(), as objects; n < 42, so only v:older
            for v in pad("%s", n).split("older(")[1:]:
                older = Older(Number(int(v.split(")")[0])), taproot=True)
                ms = AndV(V(older, taproot=True), ms, taproot=True)
            return ms

        sizes = [808] * 4 + [807] * 8
        base = tree([MultiA(Number(1), *([k] * n), taproot=True) for n in sizes])
        size = len(base.compile())
        for target in (329482, 329483):
            ms = padded(base, target - size)
            self.assertEqual(len(ms.compile()), target)
            if target == 329482:
                ms.verify_sane()
            else:
                with self.assertRaises(DescriptorError):
                    ms.verify_sane()

    def test_valid_vectors_still_parse(self):
        a, b, c = KEYS[:3]
        for d in [
            "wsh(multi(2,%s,%s,%s))" % (a, b, c),
            "wsh(sortedmulti(2,%s,%s,%s))" % (a, b, c),
            "sh(wsh(multi(2,%s,%s)))" % (a, b),
            "wsh(multi(1,%s))" % ",".join(KEYS[:20]),
            "wsh(pkh(%s))" % H20,
            "wsh(and_v(v:pk(%s),pkh(%s)))" % (a, H20),
            "tr(%s,pkh(%s))" % (INTERNAL, H20),
            "tr(%s,multi_a(1,%s,%s))" % (INTERNAL, a, b),
            "tr(%s,sortedmulti_a(1,%s,%s))" % (INTERNAL, a, b),
        ]:
            Descriptor.from_string(d)

    def test_non_top_level_verify(self):
        """verify() still works on fragments of type K, V and W"""
        for ms in ["pk_k(%s)" % KEYS[0], "v:pk(%s)" % KEYS[0], "s:pk(%s)" % KEYS[0]]:
            Miniscript.from_string(ms).verify()
        with self.assertRaises(DescriptorError):
            Miniscript.from_string("v:pk(%s)" % KEYS[0]).verify_sane()

    def test_multi_a_is_not_n(self):
        """multi_a() can be satisfied by an empty first item, as in Core"""
        ms = "j:multi_a(1,%s,%s)" % tuple(KEYS[:2])
        with self.assertRaises(DescriptorError):
            Miniscript.from_string(ms, taproot=True).verify()

    def test_deep_nesting_is_linear(self):
        """A node's type and properties are computed once, not once per ancestor"""

        class CountedPk(Pk):
            calls = 0

            def equivalent(self):
                # once each for type, properties, ops and stack
                CountedPk.calls += 1
                return Pk.equivalent(self)

        # or_d(or_d(...,pk),pk): every or_d reads the properties of the
        # whole tree under it. Tapscript, so there is no ops limit.
        tp = {"taproot": True}
        k = Key.from_string(KEYS[0], taproot=True)
        tree = CountedPk(k, **tp)
        for _ in range(50):
            tree = OrD(tree, Pk(k, **tp), **tp)
        t = time.time()
        tree.verify_sane()
        self.assertEqual(CountedPk.calls, 4)
        self.assertTrue(time.time() - t < 1)
        # a long chain of P2WSH ops is checked quickly too
        ms = Miniscript.from_string(hash_chain(50, "pk(%s)" % KEYS[0]))
        t = time.time()
        ms.verify_sane()
        self.assertTrue(time.time() - t < 1)
