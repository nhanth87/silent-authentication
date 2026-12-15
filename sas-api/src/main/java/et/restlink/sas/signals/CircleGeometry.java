/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

/**
 * Circle geometry for Location Verification: the match rate of a requested circle R with the
 * circle N the network locates the device in, {@code (R ∩ N) / N * 100}, on a local plane
 * (equirectangular projection around N's centre — exact enough at cell size).
 */
final class CircleGeometry {

    private static final double EARTH_RADIUS_M = 6_371_000.0;

    private CircleGeometry() {
    }

    /** Distance in metres between two points, projected on the plane around the first one. */
    static double distance(double lat1, double lon1, double lat2, double lon2) {
        double x = Math.toRadians(lon2 - lon1) * Math.cos(Math.toRadians((lat1 + lat2) / 2)) * EARTH_RADIUS_M;
        double y = Math.toRadians(lat2 - lat1) * EARTH_RADIUS_M;
        return Math.hypot(x, y);
    }

    /** Area of the intersection of two circles of radii r1, r2 whose centres are d apart. */
    static double intersection(double r1, double r2, double d) {
        if (d >= r1 + r2) {
            return 0;
        }
        if (d <= Math.abs(r1 - r2)) {
            double r = Math.min(r1, r2);
            return Math.PI * r * r;
        }
        double a1 = Math.acos((d * d + r1 * r1 - r2 * r2) / (2 * d * r1));
        double a2 = Math.acos((d * d + r2 * r2 - r1 * r1) / (2 * d * r2));
        return r1 * r1 * (a1 - Math.sin(2 * a1) / 2) + r2 * r2 * (a2 - Math.sin(2 * a2) / 2);
    }

    /** Share of the network area N covered by the requested area R, 0..100. */
    static double coveredShare(double reqLat, double reqLon, double reqRadius,
                               double netLat, double netLon, double netRadius) {
        double d = distance(netLat, netLon, reqLat, reqLon);
        return 100.0 * intersection(netRadius, reqRadius, d) / (Math.PI * netRadius * netRadius);
    }
}
