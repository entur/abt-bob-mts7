package no.entur.abt.bob.mts7.emulator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * The builder gives the bytes which tests had written out as hex.
 */

public class CommandApduBuilderTest {

	// what a reader selects: the first part of the application identifier of MTS7
	private static final byte[] SELECTED_APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A00000078101");

	// the application identifier of the recorded card
	private static final byte[] APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101000A0000175F96B61D");

	private static final byte[] CHALLENGE = new byte[32];

	@Test
	public void testSelectWithoutLe() {
		byte[] command = CommandApduBuilder.select(SELECTED_APPLICATION_IDENTIFIER).build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040006A00000078101");
	}

	@Test
	public void testSelectWithLe() {
		byte[] command = CommandApduBuilder.select(SELECTED_APPLICATION_IDENTIFIER)
				.withLe(0x10)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040006A0000007810110");
	}

	@Test
	public void testSelectOfTheWholeApplicationIdentifier() {
		byte[] command = CommandApduBuilder.select(APPLICATION_IDENTIFIER)
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040010A0000007810101000A0000175F96B61D00");
	}

	@Test
	public void testSelectWithExtendedLength() {
		byte[] command = CommandApduBuilder.select(SELECTED_APPLICATION_IDENTIFIER)
				.withExtendedLength()
				.withLe(0x0000)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A40400000006A000000781010000");
	}

	@Test
	public void testGetDataWithoutLe() {
		byte[] command = CommandApduBuilder.getData(0x7F21).build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F21");
	}

	@Test
	public void testGetDataWithData() {
		byte[] command = CommandApduBuilder.getData(0x7F21)
				.withData(new byte[] { 0x01 })
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F210101");
	}

	@Test
	public void testGetDataWithExtendedLength() {
		byte[] command = CommandApduBuilder.getData(0x7F21)
				.withExtendedLength()
				.withLe(0x0000)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F21000000");
	}

	@Test
	public void testGetDataOfTagOfOneByte() {
		byte[] command = CommandApduBuilder.getData(0x6E)
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA006E00");
	}

	@Test
	public void testGetNextDataWithShortLe() {
		byte[] command = CommandApduBuilder.getNextData(0x7F21)
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CC7F2100");
	}

	@Test
	public void testGetNextDataWithExtendedLength() {
		byte[] command = CommandApduBuilder.getNextData(0x7F21)
				.withExtendedLength()
				.withLe(0x0000)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CC7F21000000");
	}

	@Test
	public void testGetResponseWithoutLe() {
		byte[] command = CommandApduBuilder.getResponse().build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C00000");
	}

	@Test
	public void testGetResponseWithShortLe() {
		byte[] command = CommandApduBuilder.getResponse()
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C0000000");
	}

	@Test
	public void testGetResponseWithExtendedLength() {
		byte[] command = CommandApduBuilder.getResponse()
				.withExtendedLength()
				.withLe(0x0000)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C00000000000");
	}

	@Test
	public void testInternalAuthenticateWithoutLe() {
		byte[] command = CommandApduBuilder.internalAuthenticate(CHALLENGE).build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + "00".repeat(32));
	}

	@Test
	public void testInternalAuthenticateWithLeOfZero() {
		byte[] command = CommandApduBuilder.internalAuthenticate(CHALLENGE)
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + "00".repeat(32) + "00");
	}

	@Test
	public void testInternalAuthenticateWithLe() {
		byte[] command = CommandApduBuilder.internalAuthenticate(CHALLENGE)
				.withLe(0x40)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + "00".repeat(32) + "40");
	}

	@Test
	public void testInternalAuthenticateWithShorterChallenge() {
		byte[] command = CommandApduBuilder.internalAuthenticate(new byte[16])
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000010" + "00".repeat(16) + "00");
	}

	@Test
	public void testInternalAuthenticateWithoutChallenge() {
		// no data, so no Lc
		byte[] command = CommandApduBuilder.internalAuthenticate(new byte[0])
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000000");
	}

	@Test
	public void testInternalAuthenticateWithExtendedLength() {
		byte[] command = CommandApduBuilder.internalAuthenticate(CHALLENGE)
				.withExtendedLength()
				.withLe(0x0000)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00880000000020" + "00".repeat(32) + "0000");
	}

	@Test
	public void testCommandOfItsOwn() {
		byte[] command = new CommandApduBuilder(0x80, 0xCA, 0x9F, 0x7F)
				.withLe(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("80CA9F7F00");
	}

	@Test
	public void testShortLeOfMoreThanOneByteIsRejected() {
		CommandApduBuilder builder = CommandApduBuilder.getResponse()
				.withLe(0x100);

		assertThatIllegalStateException().isThrownBy(() -> builder.build());
	}

	@Test
	public void testShortDataOfMoreThan255BytesIsRejected() {
		CommandApduBuilder builder = CommandApduBuilder.internalAuthenticate(new byte[256]);

		assertThatIllegalStateException().isThrownBy(() -> builder.build());
	}
}
