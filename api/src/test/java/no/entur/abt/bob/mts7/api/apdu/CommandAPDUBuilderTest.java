package no.entur.abt.bob.mts7.api.apdu;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * The builder of {@linkplain CommandAPDU} gives the bytes of a command with the encoding which the constructor chooses.
 */

public class CommandAPDUBuilderTest {

	private static final byte[] CHALLENGE = new byte[32];

	@Test
	public void testCommandOfItsOwn() {
		byte[] command = CommandAPDU.newBuilder(0x80, 0xCA, 0x9F, 0x7F)
				.withNe(256)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("80CA9F7F00");
	}

	@Test
	public void testNeOfMoreThan256IsExtended() {
		// the constructor uses the extended form when the short one does not have room
		byte[] command = CommandAPDU.newBuilder(0x00, 0xC0, 0x00, 0x00)
				.withNe(257)
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00C00000000101");
	}

	@Test
	public void testDataOfMoreThan255BytesIsExtended() {
		byte[] command = CommandAPDU.newBuilder(0x00, 0x88, 0x00, 0x00)
				.withData(new byte[256])
				.build()
				.getBytes();

		assertThat(ByteArrayHexStringConverter.toHexString(command)).isEqualTo("00880000000100" + ByteArrayHexStringConverter.toHexString(new byte[256]));
	}

	@Test
	public void testWithoutNeHasNoLe() {
		CommandAPDU command = CommandAPDU.newBuilder(0x00, 0x88, 0x00, 0x00)
				.withData(CHALLENGE)
				.build();

		assertThat(command.getNe()).isEqualTo(0);
		assertThat(command.getData()).isEqualTo(CHALLENGE);
	}

	@Test
	public void testNeOfMoreThan65536IsRejected() {
		CommandAPDU.Builder builder = CommandAPDU.newBuilder(0x00, 0xC0, 0x00, 0x00)
				.withNe(65537);

		assertThatIllegalArgumentException().isThrownBy(() -> builder.build());
	}
}
