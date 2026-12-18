package no.entur.abt.bob.mts7.api.apdu;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

public class Mts7CommandLengthsTest {

	// lengths which every card must accept: short ones which ask for all of the response, as response chaining is required and extended length is not

	@Test
	public void testSelectApplicationWithShortLeMustBeAccepted() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810100");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isTrue();
	}

	@Test
	public void testSelectApplicationWithoutLeMustBeAccepted() {
		// it need not return anything
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A00000078101");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isTrue();
	}

	@Test
	public void testSelectApplicationWithExactLeNeedNotBeAccepted() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810129");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	@Test
	public void testSelectOfAFileWithoutLeNeedNotBeAccepted() {
		// the same instruction, and not select application
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A40000023F00");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	@Test
	public void testInternalAuthenticateWithShortLeMustBeAccepted() {
		byte[] command = ByteArrayHexStringConverter
				.hexStringToByteArray("0088000020" + "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" + "00");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isTrue();
	}

	@Test
	public void testInternalAuthenticateWithoutLeNeedNotBeAccepted() {
		// there is a response, which is not asked for
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	@Test
	public void testInternalAuthenticateWithExtendedLengthNeedNotBeAccepted() {
		byte[] command = ByteArrayHexStringConverter
				.hexStringToByteArray("00880000000020" + "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" + "0000");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	@Test
	public void testGetNextDataWithShortLeMustBeAccepted() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isTrue();
	}

	@Test
	public void testGetNextDataWithExtendedLeNeedNotBeAccepted() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F21000000");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	@Test
	public void testGetNextDataWithExactLeNeedNotBeAccepted() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2140");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	@Test
	public void testGetResponseWithShortLeMustBeAccepted() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00C0000000");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isTrue();
	}

	@Test
	public void testCommandWhoseLengthsDoNotAddUpNeedNotBeAccepted() {
		// Lc says 32 bytes, and there are four
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "01020304");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	@Test
	public void testCommandShorterThanAHeaderNeedNotBeAccepted() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4");

		assertThat(Mts7CommandLengths.commandMustBeAccepted(command)).isFalse();
	}

	// extended length

	@Test
	public void testShortLeIsNotExtendedLength() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100");

		assertThat(Mts7CommandLengths.isExtendedLengthCommand(command)).isFalse();
	}

	@Test
	public void testExtendedLeIsExtendedLength() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F21000000");

		assertThat(Mts7CommandLengths.isExtendedLengthCommand(command)).isTrue();
	}

	@Test
	public void testShortLcIsNotExtendedLength() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810100");

		assertThat(Mts7CommandLengths.isExtendedLengthCommand(command)).isFalse();
	}

	// wrong length

	@Test
	public void testWrongLength() {
		assertThat(Mts7CommandLengths.isWrongLengthResponse(ByteArrayHexStringConverter.hexStringToByteArray("6700"))).isTrue();
	}

	@Test
	public void testWrongLeIsNotWrongLength() {
		assertThat(Mts7CommandLengths.isWrongLengthResponse(ByteArrayHexStringConverter.hexStringToByteArray("6C40"))).isFalse();
	}

	@Test
	public void testWrongLengthWithDataIsNotWrongLength() {
		assertThat(Mts7CommandLengths.isWrongLengthResponse(ByteArrayHexStringConverter.hexStringToByteArray("016700"))).isFalse();
	}

	// wrong Le

	@Test
	public void testWrongLe() {
		assertThat(Mts7CommandLengths.isWrongLeResponse(ByteArrayHexStringConverter.hexStringToByteArray("6C40"))).isTrue();
	}

	@Test
	public void testWrongLeOf256() {
		// 00 is 256
		assertThat(Mts7CommandLengths.isWrongLeResponse(ByteArrayHexStringConverter.hexStringToByteArray("6C00"))).isTrue();
	}

	@Test
	public void testWrongLengthIsNotWrongLe() {
		assertThat(Mts7CommandLengths.isWrongLeResponse(ByteArrayHexStringConverter.hexStringToByteArray("6700"))).isFalse();
	}

	@Test
	public void testWrongLeWithDataIsNotWrongLe() {
		assertThat(Mts7CommandLengths.isWrongLeResponse(ByteArrayHexStringConverter.hexStringToByteArray("016C40"))).isFalse();
	}

	@Test
	public void testShorterThanAStatusWordIsNotWrongLe() {
		assertThat(Mts7CommandLengths.isWrongLeResponse(ByteArrayHexStringConverter.hexStringToByteArray("6C"))).isFalse();
	}

}
