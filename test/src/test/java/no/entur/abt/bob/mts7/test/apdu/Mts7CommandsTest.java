package no.entur.abt.bob.mts7.test.apdu;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * The builders of the commands of MTS7 give the bytes which tests had written out as hex.
 */

public class Mts7CommandsTest {

	// what a reader selects: the first part of the application identifier of MTS7
	private static final byte[] SELECTED_APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A00000078101");

	// the application identifier of the recorded card
	private static final byte[] APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101000A0000175F96B61D");

	private static final byte[] CHALLENGE = new byte[32];

	@Test
	public void testSelectWithoutLe() {
		byte[] command = Mts7Commands.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER).build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040006A00000078101");
	}

	@Test
	public void testSelectWithLe() {
		byte[] command = Mts7Commands.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER)
				.withNe(16)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040006A0000007810110");
	}

	@Test
	public void testSelectOfTheWholeApplicationIdentifier() {
		byte[] command = Mts7Commands.newSelectBuilder(APPLICATION_IDENTIFIER)
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A4040010A0000007810101000A0000175F96B61D00");
	}

	@Test
	public void testSelectWithExtendedLength() {
		byte[] command = Mts7Commands.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER)
				.withNe(65536)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00A40400000006A000000781010000");
	}

	@Test
	public void testGetDataWithoutLe() {
		byte[] command = Mts7Commands.newGetDataBuilder(0x7F21).build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F21");
	}

	@Test
	public void testGetDataWithData() {
		byte[] command = Mts7Commands.newGetDataBuilder(0x7F21)
				.withData(new byte[] { 0x01 })
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F210101");
	}

	@Test
	public void testGetDataWithExtendedLength() {
		byte[] command = Mts7Commands.newGetDataBuilder(0x7F21)
				.withNe(65536)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA7F21000000");
	}

	@Test
	public void testGetDataOfTagOfOneByte() {
		byte[] command = Mts7Commands.newGetDataBuilder(0x6E)
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CA006E00");
	}

	@Test
	public void testGetNextDataWithShortLe() {
		byte[] command = Mts7Commands.newGetNextDataBuilder(0x7F21)
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CC7F2100");
	}

	@Test
	public void testGetNextDataWithExtendedLength() {
		byte[] command = Mts7Commands.newGetNextDataBuilder(0x7F21)
				.withNe(65536)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00CC7F21000000");
	}

	@Test
	public void testGetResponseWithoutLe() {
		byte[] command = Mts7Commands.newGetResponseBuilder().build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C00000");
	}

	@Test
	public void testGetResponseWithShortLe() {
		byte[] command = Mts7Commands.newGetResponseBuilder()
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C0000000");
	}

	@Test
	public void testGetResponseWithExtendedLength() {
		byte[] command = Mts7Commands.newGetResponseBuilder()
				.withNe(65536)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C00000000000");
	}

	@Test
	public void testInternalAuthenticateWithoutLe() {
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(CHALLENGE).build().getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + ByteArrayHexStringConverter.toHexString(new byte[32]));
	}

	@Test
	public void testInternalAuthenticateWithLeOfZero() {
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(CHALLENGE)
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + ByteArrayHexStringConverter.toHexString(new byte[32]) + "00");
	}

	@Test
	public void testInternalAuthenticateWithLe() {
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(CHALLENGE)
				.withNe(64)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000020" + ByteArrayHexStringConverter.toHexString(new byte[32]) + "40");
	}

	@Test
	public void testInternalAuthenticateWithShorterChallenge() {
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[16])
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000010" + ByteArrayHexStringConverter.toHexString(new byte[16]) + "00");
	}

	@Test
	public void testInternalAuthenticateWithoutChallenge() {
		// no data, so no Lc
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[0])
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("0088000000");
	}

	@Test
	public void testInternalAuthenticateWithExtendedLength() {
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(CHALLENGE)
				.withNe(65536)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00880000000020" + ByteArrayHexStringConverter.toHexString(new byte[32]) + "0000");
	}
}
