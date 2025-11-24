MAX_KEY_SIZE = 20

ALPHABET      = (0..25).to_a
SUBSTITUTIONS = (0..25).map { |i| ALPHABET.rotate(-i) }

ALPHABET_BIGRAMS = ALPHABET.cartesian_product(ALPHABET)
ENGLISH_BIGRAMS  = File.read_lines("english_bigrams.txt").map(&.to_i64)

cipher_text = File.read_lines("ciphertext.txt").map(&.upcase)

def decrypt_bigram(cipher : Array(Int32), key : Tuple(Int32, Int32)) : Int32
  a = SUBSTITUTIONS.unsafe_fetch(key.unsafe_fetch(0)).unsafe_fetch(cipher.unsafe_fetch(0))
  b = SUBSTITUTIONS.unsafe_fetch(key.unsafe_fetch(1)).unsafe_fetch(cipher.unsafe_fetch(1))

  a * 26 + b
end

def decrypt(cipher : String, key : Array(Int32)) : String
  cyclic_key = key.cycle
  cipher.chars.map { |c|
    if ('A'..'Z').includes?(c)
      (SUBSTITUTIONS[cyclic_key.next.as(Int32)][c.ord - 0x41] + 0x41).chr
    else
      c
    end
  }.join
end

def crack_cipher(cipher : String) : String
  channel = Channel({Array(Int32), Int64}).new

  (2..MAX_KEY_SIZE).map { |key_size|
    spawn same_thread: false do
      cipher_groups = cipher
        .gsub(/[^A-Z]/, "")
        .chars.each_slice(key_size)
        .map { |group| (0...key_size).map { |i| group.rotate(i).first(2) } }
        .to_a.transpose
        .map { |group| group.reject(&.size.< 2) }
        .map { |group| group.map { |bigram| bigram.map(&.ord.- 0x41) } }

      key_bigrams = cipher_groups.map { |group|
        ALPHABET_BIGRAMS.map { |key|
          score = group.sum { |slice| ENGLISH_BIGRAMS.unsafe_fetch(decrypt_bigram(slice, key)) }
          {key, score}
        }.max_by(&.last)
      }

      likely_key = key_bigrams.rotate(-1).zip(key_bigrams)
        .reduce({Array(Int32).new(key_bigrams.size), 0_i64}) { |(partial_key, total_score), (left, right)|
          if left.last > right.last
            {partial_key << left.first.unsafe_fetch(1), total_score + left.last}
          else
            {partial_key << right.first.unsafe_fetch(0), total_score + right.last}
          end
        }

      channel.send(likely_key)
    end
  }

  most_likely_key = (2..MAX_KEY_SIZE).map {
    channel.receive
  }.max_by(&.last).first

  decrypt(cipher, most_likely_key)
end

File.open("solution.txt", "w") do |file|
  cipher_text.each do |cipher|
    file.print "#{crack_cipher(cipher)}\n"
  end
end
