import pytest

from rmqtt_tls_manager.services.input_validation import validate_key_size


@pytest.mark.parametrize("size", [2048, 3072, 4096, 6144, 8192, 16384])
def test_supported_and_custom_rsa_key_sizes(size):
    validate_key_size(size)


@pytest.mark.parametrize("size", [0, 1024, 2047, 16385, 65536])
def test_unsafe_rsa_key_sizes_are_rejected(size):
    with pytest.raises(ValueError, match="between 2048 and 16384"):
        validate_key_size(size)
