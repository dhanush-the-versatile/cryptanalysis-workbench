"""English language statistics and sample text material for the cryptanalysis engine.

Everything here is self-contained: a training corpus (used to build trigram
log-probability tables for "English-ness" scoring), a table of well-known
English trigram frequencies used to reinforce the corpus counts, the standard
English single-letter frequency table, a common-word list, and a pool of
sentences from which random plaintexts (> 200 words) are assembled.
"""

import random
import string

ALPHABET = string.ascii_uppercase

# ---------------------------------------------------------------------------
# Standard relative frequencies of letters in English text (percent).
# ---------------------------------------------------------------------------
ENGLISH_FREQ = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702,
    "F": 2.228, "G": 2.015, "H": 6.094, "I": 6.966, "J": 0.153,
    "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749, "O": 7.507,
    "P": 1.929, "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056,
    "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150, "Y": 1.974,
    "Z": 0.074,
}

# Letters ordered from most to least frequent in English.
ENGLISH_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ"

# Well-known most-frequent English trigrams (approximate frequency, per mille).
# Used to reinforce the corpus-derived trigram counts so scoring stays robust.
TOP_TRIGRAMS = {
    "THE": 18.1, "AND": 7.3, "ING": 7.2, "ENT": 4.2, "ION": 4.2,
    "HER": 3.6, "FOR": 3.4, "THA": 3.3, "NTH": 3.3, "INT": 3.2,
    "ERE": 3.1, "TIO": 3.1, "TER": 3.0, "EST": 2.8, "ERS": 2.8,
    "ATI": 2.6, "HAT": 2.6, "ATE": 2.5, "ALL": 2.5, "ETH": 2.4,
    "HES": 2.4, "VER": 2.4, "HIS": 2.4, "OFT": 2.2, "ITH": 2.1,
    "FTH": 2.1, "STH": 2.1, "OTH": 2.1, "RES": 2.1, "ONT": 2.0,
    "DTH": 2.0, "ARE": 2.0, "REA": 1.9, "EAR": 1.9, "WAS": 1.8,
    "SIN": 1.8, "STO": 1.8, "TTH": 1.7, "STA": 1.7, "THI": 1.7,
    "TIN": 1.6, "ONE": 1.6, "WIT": 1.6, "MEN": 1.5, "OUR": 1.5,
    "EDT": 1.5, "ERA": 1.4, "EVE": 1.4, "COM": 1.4, "PER": 1.4,
}

# Common English words used by the common-word coverage score (a decrypted
# candidate that is real English will be densely covered by these substrings).
COMMON_WORDS = [
    "THE", "AND", "THAT", "HAVE", "FOR", "NOT", "WITH", "YOU", "THIS",
    "BUT", "HIS", "HER", "FROM", "THEY", "SAY", "SHE", "WILL", "ONE",
    "ALL", "WOULD", "THERE", "THEIR", "WHAT", "OUT", "ABOUT", "WHO",
    "GET", "WHICH", "WHEN", "MAKE", "CAN", "LIKE", "TIME", "JUST",
    "HIM", "KNOW", "TAKE", "PEOPLE", "INTO", "YEAR", "YOUR", "GOOD",
    "SOME", "COULD", "THEM", "SEE", "OTHER", "THAN", "THEN", "NOW",
    "LOOK", "ONLY", "COME", "OVER", "THINK", "ALSO", "BACK", "AFTER",
    "USE", "TWO", "HOW", "OUR", "WORK", "FIRST", "WELL", "WAY", "EVEN",
    "NEW", "WANT", "BECAUSE", "ANY", "THESE", "GIVE", "DAY", "MOST",
    "US", "WAS", "ARE", "BEEN", "HAS", "HAD", "WERE", "SAID", "EACH",
    "MANY", "MORE", "SUCH", "THROUGH", "BETWEEN", "BEFORE", "UNDER",
    "WHILE", "SHOULD", "WHERE", "BEING", "EVERY", "GREAT", "MIGHT",
    "STILL", "OWN", "SMALL", "FOUND", "THOSE", "NEVER", "WATER",
    "LIGHT", "WORLD", "YEARS", "PLACE", "WITHOUT", "AGAIN", "AGAINST",
    "SYSTEM", "SCIENCE", "LETTER", "LETTERS", "CIPHER", "MESSAGE",
]

# ---------------------------------------------------------------------------
# Training corpus for trigram statistics (original English prose).
# ---------------------------------------------------------------------------
TRAINING_TEXT = """
The study of secret writing is nearly as old as writing itself. From the
earliest days of recorded history, people have wanted to send messages that
only the intended reader could understand. Merchants hid the details of their
trade routes, generals concealed their orders from the enemy, and lovers
disguised their letters from curious eyes. Over the centuries these simple
tricks grew into a rich body of knowledge that we now call cryptography, and
the art of breaking such systems became known as cryptanalysis.

Classical ciphers work by replacing letters with other letters or by moving
letters into a different order. A substitution cipher swaps each letter of the
message for another symbol according to a fixed rule, while a transposition
cipher leaves the letters unchanged but shuffles their positions. Both ideas
seem strong at first glance, yet each one leaves a trace in the ciphertext
that a careful analyst can measure and exploit. The most powerful of these
traces is the natural frequency of letters in ordinary language. In English,
the letter e appears far more often than any other, followed by t, a, o, and
i, and this pattern survives many simple attempts to hide it.

Frequency analysis was first described by Arab scholars more than a thousand
years ago, and it remains the foundation of classical cryptanalysis today.
By counting how often each symbol appears in a ciphertext and comparing the
result with the known behaviour of the language, an analyst can begin to
guess which symbol stands for which letter. Short common words, repeated
patterns, and the spacing between them all provide further clues. When the
cipher uses several alphabets in rotation, the counting must be done more
carefully, but statistical measures such as the index of coincidence still
reveal the period of the key and open the door to a full solution.

Modern computers have made these old attacks almost instant. A program can
count letters, test thousands of candidate keys, and score each attempt
against a model of the language in a fraction of a second. Hill climbing and
other search methods let a machine wander through the space of possible keys,
keeping every change that makes the result look more like real text. What
once demanded weeks of patient work by a skilled analyst can now be finished
before the user has taken a breath. Studying these techniques teaches us why
modern encryption must be built on much harder mathematical problems, and it
gives students a clear and enjoyable path into the science of information
security. The lessons of the past still shape the systems that protect our
messages, our money, and our privacy in the present day. Every strong cipher
in use now was designed by people who first learned how the old ones were
broken, and every new attack begins with the same simple habit of counting
letters and looking for patterns that should not be there. History rewards
the reader who pays close attention to small details, and nowhere is that
more true than in the long contest between the maker of codes and the person
who sets out to break them. That contest continues quietly every day inside
the machines we carry, and the winner is decided by mathematics rather than
by luck. Good analysts learn to trust the numbers and to check every guess
against the evidence before they accept it as the truth.
"""

# ---------------------------------------------------------------------------
# Sentence pool for random plaintext generation (> 200 words).
# ---------------------------------------------------------------------------
SENTENCE_POOL = [
    "The morning sun climbed slowly over the quiet hills while the river below carried small boats toward the distant harbour.",
    "Scientists across the world continue to study the deep ocean because vast regions of it remain completely unexplored to this day.",
    "The old library at the centre of the town holds thousands of books that generations of readers have carefully preserved.",
    "Farmers in the northern valley planted their fields early this year since the winter rains had softened the ground.",
    "A gentle breeze moved through the tall grass as the children played beside the stone bridge near the mill.",
    "Engineers spent many months designing the new railway line that now connects the coastal villages with the capital city.",
    "The museum unveiled a remarkable collection of ancient coins discovered during the excavation of the ruined fortress.",
    "Every evening the lighthouse keeper climbed the narrow stairs to light the great lamp that guided sailors home.",
    "Students gathered in the lecture hall to hear the visiting professor explain her research on distant galaxies.",
    "The baker opened his shop before dawn and filled the street with the warm smell of fresh bread.",
    "Travellers who cross the high mountain pass often stop at the small inn to rest and share their stories.",
    "The orchestra rehearsed late into the night preparing for the grand concert planned for the spring festival.",
    "Historians believe the ancient trade route passed directly through the valley where the modern highway now runs.",
    "The young painter spent the whole summer capturing the changing colours of the harbour at sunset.",
    "Volunteers worked together throughout the weekend to repair the old wooden footbridge across the stream.",
    "The observatory on the hill gives visitors a clear view of the night sky far from the city lights.",
    "Local fishermen say the best catch comes just after the tide turns beneath the tall white cliffs.",
    "The gardener planted rows of tulips along the path leading from the gate to the fountain.",
    "A sudden storm swept across the plain and forced the shepherds to gather their flocks before nightfall.",
    "The committee announced that the annual science fair would be held in the great hall next month.",
    "Merchants from distant lands once filled the market square with silk and spices and rare glass.",
    "The carpenter measured each plank twice before cutting it to build the frame of the new barn.",
    "Explorers mapped the winding river for hundreds of miles before reaching the great waterfall in the south.",
    "The night train rolled quietly through sleeping villages carrying letters and parcels to the northern towns.",
    "Teachers encouraged the pupils to ask questions about everything they observed during the field trip.",
    "The clockmaker adjusted the tiny gears with steady hands until the old tower clock kept perfect time.",
    "Autumn leaves drifted across the courtyard as the students hurried between their morning classes.",
    "The research vessel anchored near the reef so the divers could study the coral through the clear water.",
    "A flock of white birds circled the harbour before settling on the roofs of the fishing huts.",
    "The mayor opened the new public garden and thanked the many citizens who had planted the trees.",
    "Craftsmen in the old quarter still weave carpets using patterns handed down through many generations.",
    "The astronomer recorded the position of the bright comet every night for an entire month.",
    "Heavy snow closed the mountain road so the villagers stored enough food to last until the thaw.",
    "The violin maker chose the wood carefully because the tone of the instrument depends on its grain.",
    "Archaeologists uncovered a mosaic floor showing ships and dolphins beneath the ruins of the villa.",
    "The postman knew every family along the coast road and often carried news between the farms.",
    "Bright lanterns floated down the river during the festival while music echoed from the bridges.",
    "The chess club met every Thursday evening in the small room above the bakery.",
    "Rain fell softly on the greenhouse roof while the botanist sorted seeds from her latest expedition.",
    "The blacksmith repaired the iron gate of the churchyard before the winter storms arrived.",
]


def clean_letters(text: str) -> str:
    """Uppercase and strip everything that is not A-Z."""
    return "".join(ch for ch in text.upper() if "A" <= ch <= "Z")


def random_plaintext(min_words: int = 210, seed: int | None = None) -> str:
    """Assemble a random plaintext of more than `min_words` words."""
    rng = random.Random(seed)
    sentences = SENTENCE_POOL[:]
    rng.shuffle(sentences)
    chosen: list[str] = []
    count = 0
    for s in sentences:
        chosen.append(s)
        count += len(s.split())
        if count >= min_words:
            break
    return " ".join(chosen)
