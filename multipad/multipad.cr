cipher_bytes = File.read_lines("ciphertext.txt").map { |cipher|
  cipher.chars.each_slice(2).map { |hex| hex.join.to_u8(16) }.to_a
}

key_size = cipher_bytes.max_by(&.size).size

# Groups characters of all ciphertexts by their relative position.
grouped = cipher_bytes
  # Pad each line with zeros to allow transpose function to work properly.
  .map { |cipher| cipher + Array.new(key_size - cipher.size, 0) }
  .transpose.map { |group| group.reject(&.zero?) }

key = grouped.map { |g|
  g.map { |l|
    probability = g.count { |r|
      xor = l ^ r
      xor.in?(0x41..0x5A) || xor.in?(0x61..0x7A) || xor.zero?
    }
    {l, probability}
  }.max_by(&.last).first ^ ' '.ord
}

decrypted = cipher_bytes.last.zip(key).map { |c, k| (c ^ k).chr }.join

File.write("solution.txt", decrypted)