@testable import AppChain
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers
import XCTest

/// RGBImage(encoded:) on synthetic pictures: size limit and EXIF orientation.
final class StillImageDecodingTests: XCTestCase {
    /// A picture whose left half is red and right half is blue, encoded with an optional EXIF orientation.
    private func encoded(width: Int, height: Int, type: UTType = .png, orientation: Int? = nil) throws -> Data {
        let context = try XCTUnwrap(CGContext(data: nil, width: width, height: height, bitsPerComponent: 8,
            bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue))
        context.setFillColor(red: 1, green: 0, blue: 0, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: width / 2, height: height))
        context.setFillColor(red: 0, green: 0, blue: 1, alpha: 1)
        context.fill(CGRect(x: width / 2, y: 0, width: width - width / 2, height: height))
        let image = try XCTUnwrap(context.makeImage())
        let data = NSMutableData()
        let destination = try XCTUnwrap(CGImageDestinationCreateWithData(data, type.identifier as CFString, 1, nil))
        let properties = orientation.map { [kCGImagePropertyOrientation: $0] as CFDictionary }
        CGImageDestinationAddImage(destination, image, properties)
        XCTAssertTrue(CGImageDestinationFinalize(destination))
        return data as Data
    }

    func testPictureWithinLimitKeepsItsSize() throws {
        let image = try RGBImage(encoded: encoded(width: 640, height: 480))
        XCTAssertEqual([image.width, image.height], [640, 480])
    }

    func testLargerPictureIsScaledToTheLimit() throws {
        let image = try RGBImage(encoded: encoded(width: 6000, height: 300))
        XCTAssertEqual(image.width, RGBImage.maximumSide)
        XCTAssertEqual(Double(image.height), 300.0 * 4096 / 6000, accuracy: 1)
        XCTAssertGreaterThan(image.pixel(10, 100, 0), 200)          // left: red
        XCTAssertGreaterThan(image.pixel(4085, 100, 2), 200)        // right: blue
    }

    func testExifOrientationIsApplied() throws {
        // Orientation 6: the stored picture must be turned 90 degrees clockwise, so its left half goes on top.
        let image = try RGBImage(encoded: encoded(width: 400, height: 200, type: .jpeg, orientation: 6))
        XCTAssertEqual([image.width, image.height], [200, 400])
        XCTAssertGreaterThan(image.pixel(100, 50, 0), 200)
        XCTAssertLessThan(image.pixel(100, 50, 2), 60)
        XCTAssertGreaterThan(image.pixel(100, 350, 2), 200)
        XCTAssertLessThan(image.pixel(100, 350, 0), 60)
    }
}
