package no.entur.abt.bob.mts7.api.apdu;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * The builder of {@linkplain CommandAPDU} gives the bytes which tests had written out as hex.
 */

public class CommandAPDUBuilderTest {

	// what a reader selects: the first part of the application identifier of MTS7
	private static final byte[] SELECTED_APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A00000078101");

	// the application identifier of the recorded card
	private static final byte[] APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101000A0000175F96B61D");

	private static final byte[] CHALLENGE = new byte[32];

	@Test
	public void testSelectWithoutLe() {
		byte[] command = CommandAPDU.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER).build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040006A00000078101");
	}

	@Test
	public void testSelectWithLe() {
		byte[] command = CommandAPDU.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER)
				.withLe(0x10)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040006A0000007810110");
	}

	@Test
	public void testSelectOfTheWholeApplicationIdentifier() {
		byte[] command = CommandAPDU.newSelectBuilder(APPLICATION_IDENTIFIER)
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040010A0000007810101000A0000175F96B61D00");
	}

	@Test
	public void testSelectWithExtendedLength() {
		byte[] command = CommandAPDU.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER)
				.withExtendedLength()
				.withLe(0x0000)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A40400000006A000000781010000");
	}

	@Test
	public void testGetDataWithoutLe() {
		byte[] command = CommandAPDU.newGetDataBuilder(0x7F21).build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F21");
	}

	@Test
	public void testGetDataWithData() {
		byte[] command = CommandAPDU.newGetDataBuilder(0x7F21)
				.withData(new byte[] { 0x01 })
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F210101");
	}

	@Test
	public void testGetDataWithExtendedLength() {
		byte[] command = CommandAPDU.newGetDataBuilder(0x7F21)
				.withExtendedLength()
				.withLe(0x0000)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F21000000");
	}

	@Test
	public void testGetDataOfTagOfOneByte() {
		byte[] command = CommandAPDU.newGetDataBuilder(0x6E)
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA006E00");
	}

	@Test
	public void testGetNextDataWithShortLe() {
		byte[] command = CommandAPDU.newGetNextDataBuilder(0x7F21)
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CC7F2100");
	}

	@Test
	public void testGetNextDataWithExtendedLength() {
		byte[] command = CommandAPDU.newGetNextDataBuilder(0x7F21)
				.withExtendedLength()
				.withLe(0x0000)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CC7F21000000");
	}

	@Test
	public void testGetResponseWithoutLe() {
		byte[] command = CommandAPDU.newGetResponseBuilder().build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C00000");
	}

	@Test
	public void testGetResponseWithShortLe() {
		byte[] command = CommandAPDU.newGetResponseBuilder()
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C0000000");
	}

	@Test
	public void testGetResponseWithExtendedLength() {
		byte[] command = CommandAPDU.newGetResponseBuilder()
				.withExtendedLength()
				.withLe(0x0000)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C00000000000");
	}

	@Test
	public void testInternalAuthenticateWithoutLe() {
		byte[] command = CommandAPDU.newInternalAuthenticateBuilder(CHALLENGE).build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + "00".repeat(32));
	}

	@Test
	public void testInternalAuthenticateWithLeOfZero() {
		byte[] command = CommandAPDU.newInternalAuthenticateBuilder(CHALLENGE)
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + "00".repeat(32) + "00");
	}

	@Test
	public void testInternalAuthenticateWithLe() {
		byte[] command = CommandAPDU.newInternalAuthenticateBuilder(CHALLENGE)
				.withLe(0x40)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + "00".repeat(32) + "40");
	}

	@Test
	public void testInternalAuthenticateWithShorterChallenge() {
		byte[] command = CommandAPDU.newInternalAuthenticateBuilder(new byte[16])
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000010" + "00".repeat(16) + "00");
	}

	@Test
	public void testInternalAuthenticateWithoutChallenge() {
		// no data, so no Lc
		byte[] command = CommandAPDU.newInternalAuthenticateBuilder(new byte[0])
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000000");
	}

	@Test
	public void testInternalAuthenticateWithExtendedLength() {
		byte[] command = CommandAPDU.newInternalAuthenticateBuilder(CHALLENGE)
				.withExtendedLength()
				.withLe(0x0000)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00880000000020" + "00".repeat(32) + "0000");
	}

	@Test
	public void testCommandOfItsOwn() {
		byte[] command = CommandAPDU.newBuilder(0x80, 0xCA, 0x9F, 0x7F)
				.withLe(0x00)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("80CA9F7F00");
	}

	@Test
	public void testShortLeOfMoreThanOneByteIsRejected() {
		CommandAPDU.Builder builder = CommandAPDU.newGetResponseBuilder()
				.withLe(0x100);

		assertThatIllegalStateException().isThrownBy(() -> builder.build());
	}

	@Test
	public void testShortDataOfMoreThan255BytesIsRejected() {
		CommandAPDU.Builder builder = CommandAPDU.newInternalAuthenticateBuilder(new byte[256]);

		assertThatIllegalStateException().isThrownBy(() -> builder.build());
	}

	@Test
	public void testLeOfZeroAsksForUpTo256Bytes() {
		// the builder takes the Le as it is encoded, the command has Ne
		CommandAPDU command = CommandAPDU.newGetResponseBuilder()
				.withLe(0x00)
				.build();

		assertThat(command.getNe()).isEqualTo(256);
	}

	@Test
	public void testExtendedLeOfZeroAsksForUpTo65536Bytes() {
		CommandAPDU command = CommandAPDU.newGetResponseBuilder()
				.withExtendedLength()
				.withLe(0x0000)
				.build();

		assertThat(command.getNe()).isEqualTo(65536);
	}

	@Test
	public void testWithoutLeAsksForNoData() {
		CommandAPDU command = CommandAPDU.newInternalAuthenticateBuilder(CHALLENGE).build();

		assertThat(command.getNe()).isEqualTo(0);
		assertThat(command.getData()).isEqualTo(CHALLENGE);
	}
}
