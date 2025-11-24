require "http"

ENDPOINT = ""

message_blocks = File.read("message.txt").rjust(128, '0').chars.each_slice(32).map(&.join).to_a
orig_iv = File.read("iv.txt").to_u128(16)

ivs = message_blocks.reverse.map { |block|
  puts "Attempting to crack message block: #{block}"

  iv = 0_u128
  key_stream = 0_u128

  (0...16).each do |i|
    iv = 0_u128
    (0...i).each do |j|
      iv |= ((key_stream >> (j * 8) & 0xFF) ^ (i + 1)) << (j * 8)
    end

    (0...255).each do
      iv += 1_u128 << (i * 8)

      response = HTTP::Client.get("#{ENDPOINT}/index/message/#{block}/iv/#{iv.to_s(16).rjust(32, '0')}")

      print "\rPartial IV: #{iv.to_s(16).rjust(32, '0')}"

      break if response.status_code == 200
    end

    key_stream |= ((iv >> (i * 8)) ^ (i + 1)) << (i * 8)
  end

  puts ""
  puts "Cracked key stream: #{key_stream.to_s(16)}"
  puts ""
  iv
}

key_stream = ivs.each_with_index.map { |iv, i|
  if i < ivs.size - 1
    iv ^ 0x10101010101010101010101010101010_u128
  else
    iv
  end
}.to_a.reverse.rotate(1)

converted_message_blocks = message_blocks.each_with_index.map { |m, i|
  if i == 3
    orig_iv ^ 0x10101010101010101010101010101010_u128
  else
    m.to_u128(16)
  end
}

decrypted = converted_message_blocks.zip(key_stream).map { |m, k|
  d = m ^ k

  (0...16).map { |i|
    ((d >> ((15 - i) * 8)) & 0xFF)
  }.select { |c| c >= 0x20 && c <= 0x7e }.map(&.chr).join
}.rotate(-1).join

puts "Decrypted message: #{decrypted}"

File.write("solution-webservice.txt", decrypted)
