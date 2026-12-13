# IP address and CIDR range parsing and matching shared by `RemoteIp`
# (trusted-proxy walks) and `RateLimit::IpBlocklist` /
# `RateLimit::IpSafelist` (blocked and safelisted ranges). One parser,
# so every module agrees on what counts as an address.
module ActionDispatch
  module IpAddress
    # Parse an address or CIDR range.
    #
    # @param text [String] an exact address or CIDR range
    # @return [Array, nil] [family, value, prefix] on success, or nil
    #   when the text is not a valid address or range
    def self.parse_range(text)
      slash = text.index("/")
      address_text = slash.nil? ? text : text[0, slash]
      prefix_text = slash.nil? ? "" : text[slash + 1, text.length]
      parsed = parse_address(address_text)
      return nil if parsed.nil?

      family = parsed[0]
      max_prefix = family == 4 ? 32 : 128
      if prefix_text.empty?
        prefix = max_prefix
      else
        return nil unless digits?(prefix_text)

        prefix = prefix_text.to_i
        return nil if prefix > max_prefix
      end
      [family, parsed[1], prefix]
    end

    # Parse an exact address.
    #
    # @param text [String] an IPv4 or IPv6 address
    # @return [Array, nil] [family, value] on success, or nil when the
    #   text is not a valid address
    def self.parse_address(text)
      return nil if text.empty?
      return nil unless text.index("/").nil?

      if text.index(":")
        groups = parse_ipv6(text)
        return nil if groups.nil?

        return [6, groups]
      end

      octets = parse_ipv4(text)
      return nil if octets.nil?

      [4, octets]
    end

    def self.ipv4_int(octets)
      (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
    end

    # Normalize an address for parsing and matching: surrounding space
    # goes, case folds, and an IPv4-mapped IPv6 prefix (`::ffff:`)
    # drops so a mapped client reads as its IPv4 address.
    #
    # @param text [String] the address text to normalize
    # @return [String] the normalized address text
    def self.normalize_ip(text)
      value = text.to_s.strip.downcase
      value = value.sub("::ffff:", "") if value.start_with?("::ffff:")
      value
    end

    # Whether an address falls inside a parsed range. The address is
    # normalized first, and an IPv4-mapped IPv6 client matches the
    # IPv4 range it maps into.
    #
    # @param range [Array] a range from `parse_range`
    # @param ip_text [String] the address to test
    # @return [Boolean] true when the address is inside the range
    def self.range_matches?(range, ip_text)
      parsed = parse_address(normalize_ip(ip_text))
      return false if parsed.nil?

      family = range[0]
      return false unless parsed[0] == family

      if family == 4
        prefix = range[2]
        return true if prefix == 0

        shift = 32 - prefix
        return (ipv4_int(parsed[1]) >> shift) == (ipv4_int(range[1]) >> shift)
      end

      prefix = range[2]
      groups = parsed[1]
      range_groups = range[1]
      full_groups = 0
      remainder = prefix
      while remainder >= 16
        full_groups += 1
        remainder -= 16
      end
      index = 0
      while index < full_groups
        return false unless groups[index] == range_groups[index]

        index += 1
      end
      if remainder > 0
        mask = (0xffff << (16 - remainder)) & 0xffff
        return (groups[full_groups] & mask) == (range_groups[full_groups] & mask)
      end
      true
    end

    def self.parse_ipv4(text)
      parts = text.split(".")
      return nil unless parts.length == 4

      octets = []
      parts.each do |part|
        return nil unless digits?(part)
        return nil if part.length > 1 && part.getbyte(0) == 48

        value = part.to_i
        return nil if value > 255

        octets << value
      end
      octets
    end

    def self.parse_ipv6(text)
      return nil unless text.index("%").nil?

      segments = text.split(":")
      last = segments[segments.length - 1].to_s
      if last.index(".")
        octets = parse_ipv4(last)
        return nil if octets.nil?

        segments[segments.length - 1] = format("%04x", (octets[0] << 8) | octets[1])
        segments << format("%04x", (octets[2] << 8) | octets[3])
        text = segments.join(":")
      end

      compression = text.index("::")
      if compression
        right_text = text[compression + 2, text.length]
        return nil unless right_text.index("::").nil?

        left = parse_hex_groups(text[0, compression])
        right = parse_hex_groups(right_text)
        return nil if left.nil? || right.nil?

        zeros = 8 - left.length - right.length
        return nil if zeros < 0

        groups = []
        left.each { |group| groups << group }
        zero_index = 0
        while zero_index < zeros
          groups << 0
          zero_index += 1
        end
        right.each { |group| groups << group }
        return groups
      end

      groups = parse_hex_groups(text)
      return nil if groups.nil?
      return nil unless groups.length == 8

      groups
    end

    def self.parse_hex_groups(text)
      return [] if text.empty?

      groups = []
      text.split(":").each do |part|
        value = hex_group(part)
        return nil if value.nil?

        groups << value
      end
      groups
    end

    def self.hex_group(part)
      return nil if part.empty? || part.length > 4

      value = 0
      index = 0
      while index < part.length
        nibble = hex_nibble(part.getbyte(index))
        return nil if nibble.nil?

        value = (value << 4) | nibble
        index += 1
      end
      value
    end

    def self.hex_nibble(byte)
      if byte >= 48 && byte <= 57
        return byte - 48
      end
      if byte >= 97 && byte <= 102
        return byte - 87
      end
      if byte >= 65 && byte <= 70
        return byte - 55
      end
      nil
    end

    def self.digits?(text)
      return false if text.empty?

      index = 0
      while index < text.length
        byte = text.getbyte(index)
        return false if byte < 48 || byte > 57

        index += 1
      end
      true
    end
    private_class_method :parse_ipv4, :parse_ipv6, :parse_hex_groups, :hex_group,
                         :hex_nibble, :digits?
  end
end
