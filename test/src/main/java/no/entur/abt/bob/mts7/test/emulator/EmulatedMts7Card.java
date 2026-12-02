package no.entur.abt.bob.mts7.test.emulator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.function.Consumer;
import java.util.function.Supplier;

import no.entur.abt.bob.mts7.api.Mts7Exception;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.emulator.authenticate.InternalAuthenticateBuilder;
import no.entur.abt.bob.mts7.test.emulator.data.GetApplicationRelatedDataBuilder;
import no.entur.abt.bob.mts7.test.emulator.mtb.GetMobileTicketBundleBuilder;
import no.entur.abt.bob.mts7.test.emulator.select.SelectApplicationBuilder;
import no.entur.abt.bob.mts7.utils.nfc.Card;

/**
 * An MTS7 card with keys of its own: its certificate (MTB) is issued by a {@linkplain EmulatedMts7CardIssuer}, and it signs the challenge which it gets with its private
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
 * A handler is created when it is chosen, from the resources of the card, so whatever goes wrong in creating it is thrown there. A handler may keep track
 * of what it has been asked, so it is for one card: build one card with a builder.
 */

public class EmulatedMts7Card implements Card, Mts7Exchange {

	/** The message of the {@linkplain IOException} which the reader gets from a card which does not respond. */
	public static final String LOST_MESSAGE = "Tag was lost";

	public static Builder newBuilder(Mts7CardResources resources) {
		return new Builder(resources);
	}

	/**
	 * A builder for a card with the resources which are supplied, which may be the builder of them, so that a card is made in one chain:
	 *
	 * <pre>
	 * EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(issuer).withMajorVersion("2")).build();
	 * </pre>
	 *
	 * @param resources supplies the resources, which are taken here
	 * @return the builder
	 */

	public static Builder newBuilder(Supplier<Mts7CardResources> resources) {
		return new Builder(resources.get());
	}

	public static class Builder {

		private final Mts7CardResources resources;

		private SelectApplication selectApplication;
		private GetApplicationRelatedData getApplicationRelatedData;
		private GetMobileTicketBundle getMobileTicketBundle;
		private InternalAuthenticate internalAuthenticate;

		Builder(Mts7CardResources resources) {
			this.resources = resources;
		}

		/**
		 * @param selectApplication chooses what the card does when the application is selected; by default it returns the File Management Data
		 * @return this builder
		 */

		public Builder withSelectApplication(Consumer<SelectApplicationBuilder> selectApplication) {
			SelectApplicationBuilder builder = new SelectApplicationBuilder(resources);
			selectApplication.accept(builder);
			this.selectApplication = builder.build();
			return this;
		}

		/**
		 * @param getApplicationRelatedData chooses what the card does when it is asked for its application-related data (6E); by default it returns it
		 * @return this builder
		 */

		public Builder withGetApplicationRelatedData(Consumer<GetApplicationRelatedDataBuilder> getApplicationRelatedData) {
			GetApplicationRelatedDataBuilder builder = new GetApplicationRelatedDataBuilder(resources);
			getApplicationRelatedData.accept(builder);
			this.getApplicationRelatedData = builder.build();
			return this;
		}

		/**
		 * @param getMobileTicketBundle chooses what the card does when it is asked for its MTB; by default it returns it
		 * @return this builder
		 */

		public Builder withGetMobileTicketBundle(Consumer<GetMobileTicketBundleBuilder> getMobileTicketBundle) {
			GetMobileTicketBundleBuilder builder = new GetMobileTicketBundleBuilder(resources);
			getMobileTicketBundle.accept(builder);
			this.getMobileTicketBundle = builder.build();
			return this;
		}

		/**
		 * @param internalAuthenticate chooses what the card does when it is asked to sign a challenge; by default it signs it with its private key
		 * @return this builder
		 */

		public Builder withInternalAuthenticate(Consumer<InternalAuthenticateBuilder> internalAuthenticate) {
			InternalAuthenticateBuilder builder = new InternalAuthenticateBuilder(resources);
			internalAuthenticate.accept(builder);
			this.internalAuthenticate = builder.build();
			return this;
		}

		/**
		 * @return the card. A handler may keep track of what it has been asked, so build one card with a builder.
		 */

		public EmulatedMts7Card build() {
			// what was not chosen is what a valid card does
			return new EmulatedMts7Card(resources, selectApplication != null ? selectApplication : new SelectApplicationBuilder(resources).build(),
					getApplicationRelatedData != null ? getApplicationRelatedData : new GetApplicationRelatedDataBuilder(resources).build(),
					getMobileTicketBundle != null ? getMobileTicketBundle : new GetMobileTicketBundleBuilder(resources).build(),
					internalAuthenticate != null ? internalAuthenticate : new InternalAuthenticateBuilder(resources).build());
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
	 * @return no tag id: the card is not on a reader
	 */

	@Override
	public byte[] getTagId() {
		return null;
	}

	/**
	 * Read the card as a reader does, with a challenge which is random: select application, the application-related data if the select application
	 * response does not have it, the MTB, and internal authenticate. The exchanges are what a device sends to a backend.
	 *
	 * @return the commands which were sent, and the responses of the card
	 * @throws IOException   if the card does not respond
	 * @throws Mts7Exception if the card cannot be read
	 */

	public Mts7ApduExchanges read() throws IOException, Mts7Exception {
		return read(resources.getRandom());
	}

	/**
	 * Read the card as a reader does.
	 *
	 * @param random where the challenge comes from
	 * @return the commands which were sent, and the responses of the card
	 * @throws IOException   if the card does not respond
	 * @throws Mts7Exception if the card cannot be read
	 */

	public Mts7ApduExchanges read(Random random) throws IOException, Mts7Exception {
		return new Mts7ApduExchangesFactory(random).createCard(this, null);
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
