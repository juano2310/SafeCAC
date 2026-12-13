/*
 * Connect SafeCAC's tools to Oracle's Java Card Simulator.
 *
 * Copyright 2026 Juan Pablo Risso and the SafeCAC contributors.
 * Licensed under the Apache License, Version 2.0.
 */

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;

import javax.smartcardio.Card;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.TerminalFactory;

/**
 * Listens where pqpiv-sim does and speaks its protocol, vsmartcard's vpcd
 * framing, so pqpki, pqbridge and the tests reach a card in Oracle's Java
 * Card Simulator as they reach pqpiv-sim: with --card. Each command goes to
 * the simulator through the socket card terminal of the simulator's own
 * client (client/COMService/socketprovider.jar), which is Oracle's and is
 * not part of this repository.
 *
 * <pre>
 *   M=$JC_HOME_SIMULATOR/client/COMService/socketprovider.jar
 *   javac -proc:none -p $M --add-modules ALL-MODULE-PATH -d applet/build applet/tools/JcsimVicc.java
 *   java -p $M --add-modules ALL-MODULE-PATH -cp applet/build JcsimVicc \
 *       [--listen 127.0.0.1:35963] [--simulator 127.0.0.1:9025] [--trace]
 * </pre>
 */
public final class JcsimVicc {

    private static final byte POWER_OFF = 0x00;
    private static final byte POWER_ON = 0x01;
    private static final byte RESET = 0x02;
    private static final byte ATR = 0x04;

    private JcsimVicc() {
    }

    public static void main(String[] args) throws Exception {
        InetSocketAddress listen = address("127.0.0.1:35963");
        InetSocketAddress simulator = address("127.0.0.1:9025");
        boolean trace = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--listen" -> listen = address(args[++i]);
                case "--simulator" -> simulator = address(args[++i]);
                case "--trace" -> trace = true;
                default -> {
                    System.err.println("usage: JcsimVicc [--listen host:port] [--simulator host:port] [--trace]");
                    System.exit(2);
                }
            }
        }
        TerminalFactory factory = TerminalFactory.getInstance("SocketCardTerminalFactoryType", List.of(simulator),
                "SocketCardTerminalProvider");
        CardTerminal terminal = factory.terminals().list().get(0);
        try (ServerSocket server = new ServerSocket()) {
            server.bind(listen);
            System.err.println("jcsim-vicc: listening on " + listen + ", Java Card Simulator at " + simulator);
            while (true) {
                try (Socket host = server.accept()) {
                    host.setTcpNoDelay(true);
                    serve(host, terminal, trace);
                } catch (IOException | CardException e) {
                    System.err.println("jcsim-vicc: " + e);
                }
            }
        }
    }

    /** One host connection: a card session with the simulator for as long as it lasts. */
    private static void serve(Socket host, CardTerminal terminal, boolean trace) throws IOException, CardException {
        DataInputStream in = new DataInputStream(host.getInputStream());
        DataOutputStream out = new DataOutputStream(host.getOutputStream());
        Card card = null;
        try {
            while (true) {
                byte[] frame;
                try {
                    frame = new byte[in.readUnsignedShort()];
                } catch (EOFException e) {
                    return;
                }
                in.readFully(frame);
                if (frame.length == 1) {
                    switch (frame[0]) {
                        case POWER_ON, RESET -> {
                            if (card != null) {
                                card.disconnect(true);
                            }
                            if (!terminal.waitForCardPresent(5000)) {
                                throw new CardException("the simulator does not answer");
                            }
                            card = terminal.connect("*");
                        }
                        case POWER_OFF -> {
                            if (card != null) {
                                card.disconnect(true);
                                card = null;
                            }
                        }
                        case ATR -> write(out, card == null ? new byte[0] : card.getATR().getBytes());
                        default -> {
                        }
                    }
                    continue;
                }
                if (card == null) {
                    write(out, new byte[] { 0x6F, 0x00 });
                    continue;
                }
                // The raw form: 61 xx goes back to the host, which asks for the rest itself.
                ByteBuffer answer = ByteBuffer.allocate(65538);
                int length = card.getBasicChannel().transmit(ByteBuffer.wrap(frame), answer);
                byte[] response = Arrays.copyOf(answer.array(), length);
                if (trace) {
                    System.err.println("> " + hex(frame) + "\n< " + hex(response));
                }
                write(out, response);
            }
        } finally {
            if (card != null) {
                card.disconnect(true);
            }
        }
    }

    private static void write(DataOutputStream out, byte[] payload) throws IOException {
        out.writeShort(payload.length);
        out.write(payload);
        out.flush();
    }

    private static InetSocketAddress address(String text) {
        int colon = text.lastIndexOf(':');
        try {
            return new InetSocketAddress(InetAddress.getByName(text.substring(0, colon)),
                    Integer.parseInt(text.substring(colon + 1)));
        } catch (Exception e) {
            throw new IllegalArgumentException("not host:port: " + text);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder();
        for (byte b : Arrays.copyOf(bytes, Math.min(bytes.length, 48))) {
            text.append(String.format("%02X", b));
        }
        return bytes.length > 48 ? text + "... (" + bytes.length + " bytes)" : text.toString();
    }
}
