from quota import Quota


def test_libera_conforme_o_tempo_passa(clock):
    quota = Quota(2, 60, clock)
    assert quota.take()
    clock.advance(30)
    assert quota.take() and not quota.take() and not quota.available()
    clock.advance(30)
    assert quota.take() and not quota.take()


def test_zero_significa_nunca(clock):
    assert not Quota(0, 60, clock).take()
