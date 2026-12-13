/*
 * Install the SafeCAC PIV applet in Oracle's Java Card Simulator.
 *
 * Copyright 2026 Juan Pablo Risso and the SafeCAC contributors.
 * Licensed under the Apache License, Version 2.0.
 */

import com.oracle.javacard.ams.AMService;
import com.oracle.javacard.ams.AMServiceFactory;
import com.oracle.javacard.ams.AMSession;
import com.oracle.javacard.ams.config.CAPFile;
import com.oracle.javacard.ams.script.APDUScript;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Properties;

import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.TerminalFactory;

/**
 * Loads a CAP file into the simulator and installs the applet under the PIV
 * AID, through the simulator's GlobalPlatform card manager with SCP03. The
 * simulator's keys are the ones its Configurator put in it (tools/ in the
 * simulator's folder), given here as one hex key for enc, mac and dek.
 * Compile and run with the simulator's client modules:
 *
 * <pre>
 *   M=$JC_HOME_SIMULATOR/client/AMService/amservice.jar:$JC_HOME_SIMULATOR/client/COMService/socketprovider.jar
 *   javac -proc:none -p $M --add-modules ALL-MODULE-PATH -d applet/build applet/tools/JcsimInstall.java
 *   java -p $M --add-modules ALL-MODULE-PATH -cp applet/build JcsimInstall applet/build/safecac-piv.cap \
 *       [--simulator 127.0.0.1:9025] [--kvn 30] [--key 404142434445464748494A4B4C4D4E4F]
 * </pre>
 */
public final class JcsimInstall {

    private static final String ISD = "A000000151000000";
    private static final String PACKAGE = "aid:F05341464543414301";
    private static final String APPLET = "aid:F0534146454341430101";
    private static final String PIV = "aid:A000000308000010000100";

    private JcsimInstall() {
    }

    public static void main(String[] args) throws Exception {
        String cap = null;
        String host = "127.0.0.1";
        int port = 9025;
        String kvn = "30";
        String key = "404142434445464748494A4B4C4D4E4F";
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--simulator" -> {
                    String[] parts = args[++i].split(":");
                    host = parts[0];
                    port = Integer.parseInt(parts[1]);
                }
                case "--kvn" -> kvn = args[++i];
                case "--key" -> key = args[++i];
                default -> cap = args[i];
            }
        }
        if (cap == null) {
            System.err.println("usage: JcsimInstall <cap> [--simulator host:port] [--kvn 30] [--key hex]");
            System.exit(2);
        }
        Properties properties = new Properties();
        properties.setProperty("ISD", ISD);
        properties.setProperty(ISD + "_scp03enc_" + kvn, key);
        properties.setProperty(ISD + "_scp03mac_" + kvn, key);
        properties.setProperty(ISD + "_scp03dek_" + kvn, key);

        TerminalFactory factory = TerminalFactory.getInstance("SocketCardTerminalFactoryType",
                List.of(new InetSocketAddress(host, port)), "SocketCardTerminalProvider");
        CardTerminal terminal = factory.terminals().list().get(0);
        if (!terminal.waitForCardPresent(5000)) {
            throw new IllegalStateException("no simulator at " + host + ":" + port);
        }
        Card card = terminal.connect("*");
        CardChannel channel = card.getBasicChannel();

        AMService service = AMServiceFactory.getInstance("GP2.2");
        service.setProperties(properties);
        AMSession session = service.openSession("aid:" + ISD)
                .load(PACKAGE, CAPFile.from(cap).getBytes())
                .install(PACKAGE, APPLET, PIV);
        new APDUScript().append(session).run(channel, command -> command, response -> {
            if (response.getSW() != 0x9000) {
                System.err.println("card manager answered " + Integer.toHexString(response.getSW()));
                return true;
            }
            return false;
        });
        card.disconnect(false);
        System.err.println("installed " + APPLET + " as " + PIV);
    }
}
