package no.entur.abt.bob.mts7.test.emulator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.emulator.authenticate.InternalAuthenticateBuilder;
import no.entur.abt.bob.mts7.test.emulator.data.GetApplicationRelatedDataBuilder;
import no.entur.abt.bob.mts7.test.emulator.mtb.GetMobileTicketBundleBuilder;
import no.entur.abt.bob.mts7.test.emulator.select.SelectApplicationBuilder;
import no.entur.abt.bob.mts7.utils.nfc.Card;

/**
 * An MTS7 card with keys of its own: its certificate (MTB) is issued by a {@linkplain TestIssuer}, and it signs the challenge which it gets with its private
 * key, so that it is verified with any challenge, and by the trust chain when the verifier has the key of the issuer. A {@linkplain SimulatedCard} replays the
 * responses of a recording, and so only works for the challenge of that recording.
 * <p>
 * A card is built in two steps. First its {@linkplain Mts7CardResources resources}: its key pair, its certificate, and so on. Then the card, with a
 * {@linkplain CardCommandHandler handler} for each of the commands which a reader sends: {@linkplain SelectApplication},
 * {@linkplain GetApplicationRelatedData}, {@linkplain GetMobileTicketBundle} and {@linkplain InternalAuthenticate}. Each of them has a builder with the
 * known implementations, which is given to a consumer:
 *
 * <pre>
 * Mts7CardResources resources = Mts7CardResources.newBuilder(issuer).build();
 *
 * EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources)
 * 		.withSelectApplication(select -&gt; select.empty())
 * 		.withInternalAuthenticate(authenticate -&gt; authenticate.cloned())
 * 		.build();
 * </pre>
 *
 * A handler which is not chosen does what a valid card does. A card which sabotages the reading has another implementation of a handler, and so has a card
 * which is cloned, as that shows in how it signs. What is wrong with the certificate is among the resources.
 * <p>
 * The handlers are created when the card is built, from its resources, so each card gets handlers of its own.
 */

public class EmulatedMts7Card implements Card {

	/** The message of the {@linkplain IOException} which the reader gets from a card which does not respond. */
	public static final String LOST_MESSAGE = "Tag was lost";

	public static Builder newBuilder(Mts7CardResources resources) {
		return new Builder(resources);
	}

	public static class Builder {

		private final Mts7CardResources resources;

		private Consumer<SelectApplicationBuilder> selectApplication = builder -> {
		};
		private Consumer<GetApplicationRelatedDataBuilder> getApplicationRelatedData = builder -> {
		};
		private Consumer<GetMobileTicketBundleBuilder> getMobileTicketBundle = builder -> {
		};
		private Consumer<InternalAuthenticateBuilder> internalAuthenticate = builder -> {
		};

		Builder(Mts7CardResources resources) {
			this.resources = resources;
		}

		/**
		 * @param selectApplication chooses what the card does when the application is selected; by default it returns the File Management Data
		 * @return this builder
		 */

		public Builder withSelectApplication(Consumer<SelectApplicationBuilder> selectApplication) {
			this.selectApplication = selectApplication;
			return this;
		}

		/**
		 * @param getApplicationRelatedData chooses what the card does when it is asked for its application-related data (6E); by default it returns it
		 * @return this builder
		 */

		public Builder withGetApplicationRelatedData(Consumer<GetApplicationRelatedDataBuilder> getApplicationRelatedData) {
			this.getApplicationRelatedData = getApplicationRelatedData;
			return this;
		}

		/**
		 * @param getMobileTicketBundle chooses what the card does when it is asked for its MTB; by default it returns it
		 * @return this builder
		 */

		public Builder withGetMobileTicketBundle(Consumer<GetMobileTicketBundleBuilder> getMobileTicketBundle) {
			this.getMobileTicketBundle = getMobileTicketBundle;
			return this;
		}

		/**
		 * @param internalAuthenticate chooses what the card does when it is asked to sign a challenge; by default it signs it with its private key
		 * @return this builder
		 */

		public Builder withInternalAuthenticate(Consumer<InternalAuthenticateBuilder> internalAuthenticate) {
			this.internalAuthenticate = internalAuthenticate;
			return this;
		}

		public EmulatedMts7Card build() {
			// the handlers are created here, so that each card gets handlers of its own
			SelectApplicationBuilder selectApplicationBuilder = new SelectApplicationBuilder(resources);
			selectApplication.accept(selectApplicationBuilder);

			GetApplicationRelatedDataBuilder getApplicationRelatedDataBuilder = new GetApplicationRelatedDataBuilder(resources);
			getApplicationRelatedData.accept(getApplicationRelatedDataBuilder);

			GetMobileTicketBundleBuilder getMobileTicketBundleBuilder = new GetMobileTicketBundleBuilder(resources);
			getMobileTicketBundle.accept(getMobileTicketBundleBuilder);

			InternalAuthenticateBuilder internalAuthenticateBuilder = new InternalAuthenticateBuilder(resources);
			internalAuthenticate.accept(internalAuthenticateBuilder);

			return new EmulatedMts7Card(resources, selectApplicationBuilder.build(), getApplicationRelatedDataBuilder.build(),
					getMobileTicketBundleBuilder.build(), internalAuthenticateBuilder.build());
		}
	}

	private final Mts7CardResources resources;

	private final SelectApplication selectApplication;
	private final GetApplicationRelatedData getApplicationRelatedData;
	private final GetMobileTicketBundle getMobileTicketBundle;
	private final InternalAuthenticate internalAuthenticate;

	// the handler of the last command which was not GET RESPONSE
	private CardCommandHandler handler;

	private final List<byte[]> commands = new ArrayList<>();

	protected EmulatedMts7Card(Mts7CardResources resources, SelectApplication selectApplication, GetApplicationRelatedData getApplicationRelatedData,
			GetMobileTicketBundle getMobileTicketBundle, InternalAuthenticate internalAuthenticate) {
		this.resources = resources;
		this.selectApplication = selectApplication;
		this.getApplicationRelatedData = getApplicationRelatedData;
		this.getMobileTicketBundle = getMobileTicketBundle;
		this.internalAuthenticate = internalAuthenticate;
	}

	@Override
	public byte[] transceive(byte[] command) throws IOException {
		commands.add(command);

		if (SimulatedCard.isExtendedLength(command) && !resources.isExtendedLength()) {
			return StatusWords.WRONG_LENGTH;
		}

		int ins = command.length > 1 ? command[1] & 0xFF : -1;
		switch (ins) {
		case 0xA4:
			handler = selectApplication;
			break;
		case 0xCA: // get data: of the application-related data (6E), or of the MTB
			handler = command.length > 3 && command[2] == 0x00 && (command[3] & 0xFF) == 0x6E ? getApplicationRelatedData : getMobileTicketBundle;
			break;
		case 0xCC: // get next data
			handler = getMobileTicketBundle;
			break;
		case 0x88:
			handler = internalAuthenticate;
			break;
		case 0xC0: // get response: of the handler which it follows
			return handler != null ? handler.getResponse(command) : StatusWords.INSTRUCTION_NOT_SUPPORTED;
		default:
			return StatusWords.INSTRUCTION_NOT_SUPPORTED;
		}
		return handler.command(command);
	}

	/**
	 * @return the commands received so far
	 */

	public List<byte[]> getCommands() {
		return commands;
	}

	/**
	 * @return what the card has, and its handlers share
	 */

	public Mts7CardResources getResources() {
		return resources;
	}
}
