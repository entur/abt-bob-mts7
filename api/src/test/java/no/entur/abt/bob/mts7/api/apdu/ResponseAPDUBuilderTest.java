package no.entur.abt.bob.mts7.api.apdu;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * The builder of {@linkplain ResponseAPDU} gives the bytes which tests had written out as hex.
 */

public class ResponseAPDUBuilderTest {

	private static final byte[] DATA = ByteArrayHexStringConverter.hexStringToByteArray("A0A1A2");

	@Test
	public void testStatusWordOnly() {
		byte[] response = ResponseAPDU.newBuilder()
				.withStatusWord(0x6700)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(response)).isEqualTo("6700");
	}

	@Test
	public void testDataAndSuccess() {
		byte[] response = ResponseAPDU.newBuilder()
				.withData(DATA)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(response)).isEqualTo("A0A1A29000");
	}

	@Test
	public void testDataAndMore() {
		byte[] response = ResponseAPDU.newBuilder()
				.withData(DATA)
				.withStatusWord(0x61, 0x1B)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(response)).isEqualTo("A0A1A2611B");
	}

	@Test
	public void testStatusWordOfTwoBytesIsTheSameAsItsBytes() {
		ResponseAPDU response = ResponseAPDU.newBuilder()
				.withStatusWord(0x6C40)
				.build();

		assertThat(response.getSW1()).isEqualTo(0x6C);
		assertThat(response.getSW2()).isEqualTo(0x40);
		assertThat(response.getSW()).isEqualTo(0x6C40);
	}

	@Test
	public void testWithoutStatusWordIsRejected() {
		ResponseAPDU.Builder builder = ResponseAPDU.newBuilder()
				.withData(DATA);

		assertThatIllegalStateException().isThrownBy(() -> builder.build());
	}

	@Test
	public void testStatusWordOfMoreThanTwoBytesIsRejected() {
		ResponseAPDU.Builder builder = ResponseAPDU.newBuilder();

		assertThatIllegalArgumentException().isThrownBy(() -> builder.withStatusWord(0x10000));
	}
}
