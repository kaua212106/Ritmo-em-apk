package com.kaua.ritmo;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;

/**
 * Ocorrências detectadas, compartilhadas entre a interface e o processo :vpn.
 * Java puro (testável fora do Android). Cada alteração usa trava de arquivo e
 * troca atômica, para um processo não sobrescrever o outro.
 */
public final class OccurrenceStore {
    public static final String PENDING = "P", YES = "Y", NO = "N";
    /** Consultas do mesmo domínio dentro desta janela contam como a mesma visita. */
    public static final long VISIT_WINDOW_MS = 10 * 60 * 1000L;
    private static final long KEEP_DISMISSED_MS = 30L * 24 * 60 * 60 * 1000;
    private static final Object LOCK = new Object();

    public static final class Occurrence {
        public long id, detectedAt, lastSeen;
        public String domain, state, owner;
    }

    private interface Op<T> { T run(List<Occurrence> list, boolean[] dirty); }

    private final File dir;

    public OccurrenceStore(File dir) { this.dir = dir; }

    /** Retorna a ocorrência nova, ou null se é continuação de uma visita já registrada. */
    public Occurrence record(String domain, long now) {
        return locked((list, dirty) -> {
            dirty[0] = true;
            long id = now * 1000;
            for (Occurrence o : list) {
                if (o.domain.equals(domain) && Math.abs(now - o.lastSeen) < VISIT_WINDOW_MS) {
                    o.lastSeen = now;
                    return null;
                }
            }
            for (Occurrence o : list) if (o.id >= id) id = o.id + 1;
            Occurrence o = new Occurrence();
            o.id = id;
            o.domain = domain;
            o.detectedAt = o.lastSeen = now;
            o.state = PENDING;
            o.owner = "";
            list.add(o);
            list.removeIf(x -> NO.equals(x.state) && now - x.lastSeen > KEEP_DISMISSED_MS);
            return o;
        });
    }

    public List<Occurrence> all() {
        return locked((list, dirty) -> list);
    }

    public Occurrence find(long id) {
        for (Occurrence o : all()) if (o.id == id) return o;
        return null;
    }

    /** Só responde ocorrências pendentes. Não altera a data da detecção. */
    public boolean answer(long id, boolean relapsed) {
        return locked((list, dirty) -> {
            for (Occurrence o : list) {
                if (o.id == id && PENDING.equals(o.state)) {
                    o.state = relapsed ? YES : NO;
                    return dirty[0] = true;
                }
            }
            return false;
        });
    }

    /** Marca de qual conta é o histórico que recebeu a recaída. */
    public void setOwner(long id, String owner) {
        locked((list, dirty) -> {
            for (Occurrence o : list) {
                if (o.id == id && o.owner.isEmpty()) {
                    o.owner = owner == null ? "" : owner.replaceAll("[^A-Za-z0-9_-]", "");
                    dirty[0] = true;
                }
            }
            return null;
        });
    }

    /** Registro excluído pelo usuário: não deve ser recriado. */
    public void discard(long id) {
        locked((list, dirty) -> {
            for (Occurrence o : list) {
                if (o.id == id) {
                    o.state = NO;
                    dirty[0] = true;
                }
            }
            return null;
        });
    }

    public void clear() {
        locked((list, dirty) -> {
            list.clear();
            return dirty[0] = true;
        });
    }

    private <T> T locked(Op<T> op) {
        synchronized (LOCK) {
            try (RandomAccessFile raf = new RandomAccessFile(new File(dir, "ritmo_occurrences.lock"), "rw");
                 FileLock ignored = raf.getChannel().lock()) {
                File file = new File(dir, "ritmo_occurrences.tsv");
                List<Occurrence> list = new ArrayList<>();
                if (file.exists()) {
                    for (String line : Files.readAllLines(file.toPath(), StandardCharsets.UTF_8)) {
                        String[] p = line.split("\t", -1);
                        if (p.length < 6) continue;
                        try {
                            Occurrence o = new Occurrence();
                            o.id = Long.parseLong(p[0]);
                            o.domain = p[1];
                            o.detectedAt = Long.parseLong(p[2]);
                            o.lastSeen = Long.parseLong(p[3]);
                            o.state = p[4];
                            o.owner = p[5];
                            list.add(o);
                        } catch (NumberFormatException bad) {
                            // Linha corrompida: ignora só ela.
                        }
                    }
                }
                boolean[] dirty = {false};
                T result = op.run(list, dirty);
                if (dirty[0]) {
                    List<String> lines = new ArrayList<>();
                    for (Occurrence o : list) {
                        lines.add(o.id + "\t" + o.domain + "\t" + o.detectedAt + "\t"
                                + o.lastSeen + "\t" + o.state + "\t" + o.owner);
                    }
                    File tmp = new File(dir, "ritmo_occurrences.tmp");
                    Files.write(tmp.toPath(), lines, StandardCharsets.UTF_8);
                    Files.move(tmp.toPath(), file.toPath(),
                            StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                }
                return result;
            } catch (IOException e) {
                throw new IllegalStateException("Falha ao acessar ocorrências", e);
            }
        }
    }
}
