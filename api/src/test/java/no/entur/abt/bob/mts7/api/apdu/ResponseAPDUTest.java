package no.entur.abt.bob.mts7.api.apdu;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * Whether a {@linkplain ResponseAPDU} is a success: only status word 9000 is.
 */

public class ResponseAPDUTest {

	private static final byte[] DATA = ByteArrayHexStringConverter.hexStringToByteArray("A0A1A2");

	@Test
	public void testDataAndSuccessIsSuccess() {
		ResponseAPDU response = ResponseAPDU.newBuilder()
				.withData(DATA)
				.withStatusWord(0x9000)
				.build();

		assertThat(response.isSuccess()).isTrue();
		assertThat(response.isFailure()).isFalse();
	}

	@Test
	public void testSuccessWithoutDataIsSuccess() {
		ResponseAPDU response = ResponseAPDU.newBuilder()
				.withStatusWord(0x9000)
				.build();

		assertThat(response.isSuccess()).isTrue();
		assertThat(response.isFailure()).isFalse();
	}

	@Test
	public void testMoreIsNotSuccess() {
		// there is more to get with GET RESPONSE
		ResponseAPDU response = ResponseAPDU.newBuilder()
				.withData(DATA)
				.withStatusWord(0x61, 0x1B)
				.build();

		assertThat(response.isSuccess()).isFalse();
	}

	@Test
	public void testWrongLengthIsFailure() {
		ResponseAPDU response = ResponseAPDU.newBuilder()
				.withStatusWord(0x6700)
				.build();

		assertThat(response.isSuccess()).isFalse();
		assertThat(response.isFailure()).isTrue();
	}

	@Test
	public void testBytesOfDataAndSuccessIsSuccess() {
		byte[] response = ResponseAPDU.newBuilder()
				.withData(DATA)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		assertThat(ResponseAPDU.isSuccess(response)).isTrue();
	}

	@Test
	public void testBytesOfWrongLengthIsNotSuccess() {
		byte[] response = ResponseAPDU.newBuilder()
				.withStatusWord(0x6700)
				.build()
				.getBytes();

		assertThat(ResponseAPDU.isSuccess(response)).isFalse();
	}

	@Test
	public void testOneByteIsNotSuccess() {
		// shorter than a status word
		byte[] response = { (byte) 0x90 };

		assertThat(ResponseAPDU.isSuccess(response)).isFalse();
	}

	@Test
	public void testNoBytesIsNotSuccess() {
		assertThat(ResponseAPDU.isSuccess(new byte[0])).isFalse();
	}
}
