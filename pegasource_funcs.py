"""مولّد تلقائياً — مكتبة pegasource لـ APL.

مكتبة pegasource للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية pegasource، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

PEGASOURCE_FUNCS = {
    "بيجاساورك_بكاب_إحصاءات_بروتوكول_ديستريبوتيون": "pegasource.pcap.stats.protocol_distribution",
    "بيجاساورك_بكاب_إحصاءات_توب_تالكيرس": "pegasource.pcap.stats.top_talkers",
    "بيجاساورك_بكاب_إحصاءات_كونفيرساتيون_تابل": "pegasource.pcap.stats.conversation_table",
    "بيجاساورك_بكاب_باتيرنس_جد_ونريكوجنيزيد_بروتوكولس": "pegasource.pcap.patterns.find_unrecognized_protocols",
    "بيجاساورك_بكاب_باتيرنس_ديتيكت_بورت_سكان": "pegasource.pcap.patterns.detect_port_scan",
    "بيجاساورك_بكاب_باتيرنس_ديتيكت_بيكونينج": "pegasource.pcap.patterns.detect_beaconing",
    "بيجاساورك_بكاب_باتيرنس_ديتيكت_دنس_انوماليس": "pegasource.pcap.patterns.detect_dns_anomalies",
    "بيجاساورك_بكاب_باتيرنس_ديتيكت_لارج_ترانسفيرس": "pegasource.pcap.patterns.detect_large_transfers",
    "بيجاساورك_بكاب_ريبورت_جينيرات_ريبورت": "pegasource.pcap.report.generate_report",
    "بيجاساورك_بكاب_ريدير_اقرأ_بكاب": "pegasource.pcap.reader.read_pcap",
    "بيجاساورك_بكاب_ريدير_باكيت_سوماري": "pegasource.pcap.reader.packet_summary",
    "بيجاساورك_تيميسيريس_اوتو_اوتو_فوريكاستير": "pegasource.timeseries.auto.AutoForecaster",
    "بيجاساورك_تيميسيريس_اوتو_اوتو_فوريكاستير_بريديكت": "pegasource.timeseries.auto.AutoForecaster.predict",
    "بيجاساورك_تيميسيريس_اوتو_اوتو_فوريكاستير_بلوت": "pegasource.timeseries.auto.AutoForecaster.plot",
    "بيجاساورك_تيميسيريس_اوتو_اوتو_فوريكاستير_دياجنوستيكس": "pegasource.timeseries.auto.AutoForecaster.diagnostics",
    "بيجاساورك_تيميسيريس_اوتو_اوتو_فوريكاستير_فيت": "pegasource.timeseries.auto.AutoForecaster.fit",
    "بيجاساورك_تيميسيريس_موديلس_ساريماكس_موديل": "pegasource.timeseries.models.SARIMAXModel",
    "بيجاساورك_تيميسيريس_موديلس_ساريماكس_موديل_بريديكت": "pegasource.timeseries.models.SARIMAXModel.predict",
    "بيجاساورك_تيميسيريس_موديلس_ساريماكس_موديل_فيت": "pegasource.timeseries.models.SARIMAXModel.fit",
    "بيجاساورك_تيميسيريس_موديلس_لينير_تريند_موديل": "pegasource.timeseries.models.LinearTrendModel",
    "بيجاساورك_تيميسيريس_موديلس_لينير_تريند_موديل_بريديكت": "pegasource.timeseries.models.LinearTrendModel.predict",
    "بيجاساورك_تيميسيريس_موديلس_لينير_تريند_موديل_فيت": "pegasource.timeseries.models.LinearTrendModel.fit",
    "بيجاساورك_تيميسيريس_وتيلس_ترين_تيست_قسّم_تس": "pegasource.timeseries.utils.train_test_split_ts",
    "بيجاساورك_تيميسيريس_وتيلس_ديتيكت_سيسوناليتي": "pegasource.timeseries.utils.detect_seasonality",
    "بيجاساورك_تيميسيريس_وتيلس_رمس": "pegasource.timeseries.utils.rmse",
    "بيجاساورك_جيو_بروجيكتيون_ميتيرس_وفسيت": "pegasource.geo.projection.meters_offset",
    "بيجاساورك_جيو_بروجيكتيون_وجس_84_إلى_وتم": "pegasource.geo.projection.wgs84_to_utm",
    "بيجاساورك_جيو_بروجيكتيون_وجس_84_إلى_يتم": "pegasource.geo.projection.wgs84_to_itm",
    "بيجاساورك_جيو_بروجيكتيون_يتم_إلى_وجس_84": "pegasource.geo.projection.itm_to_wgs84",
    "بيجاساورك_جيو_ديستانك_بيرينج": "pegasource.geo.distance.bearing",
    "بيجاساورك_جيو_ديستانك_فينسينتي": "pegasource.geo.distance.vincenty",
    "بيجاساورك_جيو_ديستانك_هافيرسين": "pegasource.geo.distance.haversine",
    "بيجاساورك_جيو_يسرايل_رودس_الأقصر_مسار": "pegasource.geo.israel_roads.shortest_path",
    "بيجاساورك_جيو_يسرايل_رودس_حمّل_يسرايل_جراف": "pegasource.geo.israel_roads.load_israel_graph",
    "بيجاساورك_جيو_يسرايل_رودس_سوبجراف_بوكس": "pegasource.geo.israel_roads.subgraph_bbox",
    "بيجاساورك_داتاسيت_كلوستيرينج_بريبار_فيز_بيانات_حمّل_كاتيجوري_كيوردس": "pegasource.dataset_clustering.prepare_viz_data.load_category_keywords",
    "بيجاساورك_داتاسيت_كلوستيرينج_بريبار_فيز_بيانات_مين": "pegasource.dataset_clustering.prepare_viz_data.main",
    "بيجاساورك_داتاسيت_كلوستيرينج_داتاسيت_جينيراتور_كوروبت_نص": "pegasource.dataset_clustering.dataset_generator.corrupt_text",
    "بيجاساورك_داتاسيت_كلوستيرينج_داتاسيت_جينيراتور_مين": "pegasource.dataset_clustering.dataset_generator.main",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_ابي_ستاتوس": "pegasource.dataset_clustering.server.api_status",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_بارس_ارجس": "pegasource.dataset_clustering.server.parse_args",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_بويلد_ديفيك_فهرس": "pegasource.dataset_clustering.server.build_device_index",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_جلب_كلوستيرس": "pegasource.dataset_clustering.server.get_clusters",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_شغّل": "pegasource.dataset_clustering.server.run",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_طابق_ديفيك": "pegasource.dataset_clustering.server.match_device",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_ليفيسبان": "pegasource.dataset_clustering.server.lifespan",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_وبلود_داتاسيت": "pegasource.dataset_clustering.server.upload_dataset",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_يكسبورت_كلوستيرس_يكسيل": "pegasource.dataset_clustering.server.export_clusters_excel",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_ينفير_سوبكاتيجوري": "pegasource.dataset_clustering.server.infer_subcategory",
    "بيجاساورك_داتاسيت_كلوستيرينج_سيرفير_ينفير_كاتيجوري": "pegasource.dataset_clustering.server.infer_category",
    "بيجاساورك_داتاسيت_كلوستيرينج_فيتش_يفيكسيت_ديفيسيس_سطّح_كاتيجوريس": "pegasource.dataset_clustering.fetch_ifixit_devices.flatten_categories",
    "بيجاساورك_داتاسيت_كلوستيرينج_فيتش_يفيكسيت_ديفيسيس_مين": "pegasource.dataset_clustering.fetch_ifixit_devices.main",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_بارس_ارجس": "pegasource.dataset_clustering.cluster_hardware.parse_args",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_برينت_سوماري": "pegasource.dataset_clustering.cluster_hardware.print_summary",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_بويلد_نص_ريبريسينتاتيونس": "pegasource.dataset_clustering.cluster_hardware.build_text_representations",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_جينيرات_يمبيدينجس": "pegasource.dataset_clustering.cluster_hardware.generate_embeddings",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_حمّل_بيانات": "pegasource.dataset_clustering.cluster_hardware.load_data",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_كلوستير_توفاس": "pegasource.dataset_clustering.cluster_hardware.cluster_twophase",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_كلوستير_ديريكت": "pegasource.dataset_clustering.cluster_hardware.cluster_direct",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_كلوستير_يمبيدينجس": "pegasource.dataset_clustering.cluster_hardware.cluster_embeddings",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_مين": "pegasource.dataset_clustering.cluster_hardware.main",
    "بيجاساورك_مسار_يستيماتيون_أنواع_يستيماتيون_نتيجة": "pegasource.path_estimation.types.EstimationResult",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_بلوت_صحيح_مسار": "pegasource.path_estimation.plotting_utils.plot_true_path",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_بلوت_صحيح_مسار_عند_طبّق": "pegasource.path_estimation.plotting_utils.plot_true_path_on_map",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_بلوت_طبّق_ويث_ليرس": "pegasource.path_estimation.plotting_utils.plot_map_with_layers",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_بلوت_وبسيرفاتيونس_عند_طبّق": "pegasource.path_estimation.plotting_utils.plot_observations_on_map",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_بلوت_وبسيرفاتيونس_فقط": "pegasource.path_estimation.plotting_utils.plot_observations_only",
    "بيجاساورك_مسار_يستيماتيون_جراف_ستيتش_يستيمات_جراف_ستيتش": "pegasource.path_estimation.graph_stitch.estimate_graph_stitch",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_استار_مسار_بوليلين": "pegasource.path_estimation.graph_utils.astar_path_polyline",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_الأقصر_مسار_بوليلين": "pegasource.path_estimation.graph_utils.shortest_path_polyline",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_بروج_بوليلين_إلى_ينو": "pegasource.path_estimation.graph_utils.proj_polyline_to_enu",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_بوسيتيونس_عند_ديستانسيس": "pegasource.path_estimation.graph_utils.positions_at_distances",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_جلب_بروجيكتيد_جراف": "pegasource.path_estimation.graph_utils.get_projected_graph",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_ريسامبل_ونيفورم_وقت": "pegasource.path_estimation.graph_utils.resample_uniform_time",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_ك_نيريست_نوديس": "pegasource.path_estimation.graph_utils.k_nearest_nodes",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_ك_نيريست_نوديس_ينو": "pegasource.path_estimation.graph_utils.k_nearest_nodes_enu",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_كومديست_كسي": "pegasource.path_estimation.graph_utils.cumdist_xy",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_ميرج_بوليلينيس": "pegasource.path_estimation.graph_utils.merge_polylines",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_نود_إلى_ينو": "pegasource.path_estimation.graph_utils.node_to_enu",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_نود_كسي": "pegasource.path_estimation.graph_utils.node_xy",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_نيريست_جراف_نود": "pegasource.path_estimation.graph_utils.nearest_graph_node",
    "بيجاساورك_مسار_يستيماتيون_جراف_وتيلس_ينو_إلى_بروج_كسي": "pegasource.path_estimation.graph_utils.enu_to_proj_xy",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_انجل_ين_سيكتور": "pegasource.path_estimation.generate_synthetic_datasets.angle_in_sector",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_بويلد_ريفيرينك_تيميلين": "pegasource.path_estimation.generate_synthetic_datasets.build_reference_timeline",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_بويلد_يفينتس": "pegasource.path_estimation.generate_synthetic_datasets.build_events",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_جبس_وبسيرفاتيون": "pegasource.path_estimation.generate_synthetic_datasets.gps_observation",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_جينيرات_داتاسيت": "pegasource.path_estimation.generate_synthetic_datasets.generate_dataset",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_ساورك_كادينك": "pegasource.path_estimation.generate_synthetic_datasets.SourceCadence",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_سيركل_وبسيرفاتيون": "pegasource.path_estimation.generate_synthetic_datasets.circle_observation",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_سيل_سيكتور_وبسيرفاتيون": "pegasource.path_estimation.generate_synthetic_datasets.cell_sector_observation",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_سيمبل_مسار": "pegasource.path_estimation.generate_synthetic_datasets.simple_path",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_صحيح_بوسيتيونس_فور_ريفيرينك_تيميس": "pegasource.path_estimation.generate_synthetic_datasets.true_positions_for_reference_times",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_عينة_بورستي_تيميس": "pegasource.path_estimation.generate_synthetic_datasets.sample_bursty_times",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_عينة_ساورك_تيميس": "pegasource.path_estimation.generate_synthetic_datasets.sample_source_times",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_عينة_ونيفورم_ينتيرفال_تيميس": "pegasource.path_estimation.generate_synthetic_datasets.sample_uniform_interval_times",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_فاليدات_يفينتس": "pegasource.path_estimation.generate_synthetic_datasets.validate_events",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_كومبليكس_مسار": "pegasource.path_estimation.generate_synthetic_datasets.complex_path",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_ماك_تويرس": "pegasource.path_estimation.generate_synthetic_datasets.make_towers",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_ماك_كادينسيس": "pegasource.path_estimation.generate_synthetic_datasets.make_cadences",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_مين": "pegasource.path_estimation.generate_synthetic_datasets.main",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_نورماليز_انجل_راد": "pegasource.path_estimation.generate_synthetic_datasets.normalize_angle_rad",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_نيريست_توير": "pegasource.path_estimation.generate_synthetic_datasets.nearest_tower",
    "بيجاساورك_مسار_يستيماتيون_جيو_ريفيرينك_لوكال_ينو_ميتيرس_إلى_لون_لات": "pegasource.path_estimation.geo_reference.local_enu_meters_to_lon_lat",
    "بيجاساورك_مسار_يستيماتيون_جيو_ريفيرينك_لون_لات_إلى_لوكال_ينو_ميتيرس": "pegasource.path_estimation.geo_reference.lon_lat_to_local_enu_meters",
    "بيجاساورك_مسار_يستيماتيون_جيو_ريفيرينك_ينو_سكالار_إلى_لون_لات": "pegasource.path_estimation.geo_reference.enu_scalar_to_lon_lat",
    "بيجاساورك_مسار_يستيماتيون_شغّل_ميثود_يفالواتيون_مين": "pegasource.path_estimation.run_method_evaluation.main",
    "بيجاساورك_مسار_يستيماتيون_فيز_بلوت_يستيماتيون_طبّق": "pegasource.path_estimation.viz.plot_estimation_map",
    "بيجاساورك_مسار_يستيماتيون_فيز_بلوت_يستيماتيون_ينو": "pegasource.path_estimation.viz.plot_estimation_enu",
    "بيجاساورك_مسار_يستيماتيون_لوندون_ستريت_مسار_بوسيتيونس_ينو_الونج_وسم_والك": "pegasource.path_estimation.london_street_path.positions_enu_along_osm_walk",
    "بيجاساورك_مسار_يستيماتيون_لوندون_ستريت_مسار_حمّل_والك_جراف": "pegasource.path_estimation.london_street_path.load_walk_graph",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_دتو_ديستانك": "pegasource.path_estimation.metrics.dtw_distance",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_ديسكريت_فريتشيت": "pegasource.path_estimation.metrics.discrete_frechet",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_رمس_يوكليدين": "pegasource.path_estimation.metrics.rmse_euclidean",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_كومبوت_كل_ميتريكس": "pegasource.path_estimation.metrics.compute_all_metrics",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_ماي_اكسيس": "pegasource.path_estimation.metrics.mae_axes",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_ماي_يوكليدين": "pegasource.path_estimation.metrics.mae_euclidean",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_مسار_طول": "pegasource.path_estimation.metrics.path_length",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_هاوسدورف_أقصى": "pegasource.path_estimation.metrics.hausdorff_max",
    "بيجاساورك_مسار_يستيماتيون_ميتريكس_يندبوينت_خطأ": "pegasource.path_estimation.metrics.endpoint_error",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_استار": "pegasource.path_estimation.method_estimators.estimate_astar",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_استار_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_astar_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_بارتيكل": "pegasource.path_estimation.method_estimators.estimate_particle",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_بارتيكل_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_particle_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_ترانسفورمير": "pegasource.path_estimation.method_estimators.estimate_transformer",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_ترانسفورمير_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_transformer_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_جن": "pegasource.path_estimation.method_estimators.estimate_gnn",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_جن_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_gnn_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_ديجكسترا": "pegasource.path_estimation.method_estimators.estimate_dijkstra",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_ديجكسترا_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_dijkstra_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_كف": "pegasource.path_estimation.method_estimators.estimate_kf",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_كف_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_kf_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_لستم": "pegasource.path_estimation.method_estimators.estimate_lstm",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_لستم_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_lstm_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_هم": "pegasource.path_estimation.method_estimators.estimate_hmm",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_هم_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_hmm_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_وكف": "pegasource.path_estimation.method_estimators.estimate_ukf",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_وكف_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_ukf_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_يكف": "pegasource.path_estimation.method_estimators.estimate_ekf",
    "بيجاساورك_مسار_يستيماتيون_ميثود_يستيماتورس_يستيمات_يكف_وبس_فقط": "pegasource.path_estimation.method_estimators.estimate_ekf_obs_only",
    "بيجاساورك_مسار_يستيماتيون_ن_ترانسفورمير_موديل_بريديكت_ترانسفورمير_عند_تيميس": "pegasource.path_estimation.nn.transformer_model.predict_transformer_at_times",
    "بيجاساورك_مسار_يستيماتيون_ن_ترانسفورمير_موديل_بوسيتيونال_ينكودينج": "pegasource.path_estimation.nn.transformer_model.PositionalEncoding",
    "بيجاساورك_مسار_يستيماتيون_ن_ترانسفورمير_موديل_بوسيتيونال_ينكودينج_فوروارد": "pegasource.path_estimation.nn.transformer_model.PositionalEncoding.forward",
    "بيجاساورك_مسار_يستيماتيون_ن_ترانسفورمير_موديل_ترانسفورمير_مسار": "pegasource.path_estimation.nn.transformer_model.TransformerPath",
    "بيجاساورك_مسار_يستيماتيون_ن_ترانسفورمير_موديل_ترانسفورمير_مسار_فوروارد": "pegasource.path_estimation.nn.transformer_model.TransformerPath.forward",
    "بيجاساورك_مسار_يستيماتيون_ن_ترانسفورمير_موديل_ترين_ترانسفورمير": "pegasource.path_estimation.nn.transformer_model.train_transformer",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_بويلد_فيتور_ماتريكس": "pegasource.path_estimation.nn.dataset.build_feature_matrix",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_تراجيكتوري_داتاسيت": "pegasource.path_estimation.nn.dataset.TrajectoryDataset",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_دينورماليز_كسي": "pegasource.path_estimation.nn.dataset.denormalize_xy",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_نورم_سكال_فروم_صحيح": "pegasource.path_estimation.nn.dataset.norm_scale_from_true",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_نورماليز_فيتور_ماتريكس": "pegasource.path_estimation.nn.dataset.normalize_feature_matrix",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_نورماليز_كسي": "pegasource.path_estimation.nn.dataset.normalize_xy",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_وبس_بروكسي_كسي": "pegasource.path_estimation.nn.dataset.obs_proxy_xy",
    "بيجاساورك_مسار_يستيماتيون_ن_داتاسيت_ينتيربولات_تروث_إلى_يفينتس": "pegasource.path_estimation.nn.dataset.interpolate_truth_to_events",
    "بيجاساورك_مسار_يستيماتيون_ن_لستم_موديل_LSTM_مسار": "pegasource.path_estimation.nn.lstm_model.LSTMPath",
    "بيجاساورك_مسار_يستيماتيون_ن_لستم_موديل_LSTM_مسار_فوروارد": "pegasource.path_estimation.nn.lstm_model.LSTMPath.forward",
    "بيجاساورك_مسار_يستيماتيون_ن_لستم_موديل_بريديكت_لستم_عند_تيميس": "pegasource.path_estimation.nn.lstm_model.predict_lstm_at_times",
    "بيجاساورك_مسار_يستيماتيون_ن_لستم_موديل_ترين_لستم": "pegasource.path_estimation.nn.lstm_model.train_lstm",
    "بيجاساورك_مسار_يستيماتيون_هم_طبّق_طابق_يستيمات_هم_طبّق_طابق": "pegasource.path_estimation.hmm_map_match.estimate_hmm_map_match",
    "بيجاساورك_مسار_يستيماتيون_يفالوات_برينت_سوماري": "pegasource.path_estimation.evaluate.print_summary",
    "بيجاساورك_مسار_يستيماتيون_يفالوات_شغّل_يفالواتيون": "pegasource.path_estimation.evaluate.run_evaluation",
    "بيجاساورك_مسار_يستيماتيون_يفالوات_يستيمات_باثس_فقط": "pegasource.path_estimation.evaluate.estimate_paths_only",
    "بيجاساورك_مسار_يستيماتيون_يفالوات_يفالوات_مسار_يستيماتيون": "pegasource.path_estimation.evaluate.evaluate_path_estimation",
    "بيجاساورك_مسار_يستيماتيون_يو_اليجن_تيميس_إلى_صحيح": "pegasource.path_estimation.io.align_times_to_true",
    "بيجاساورك_مسار_يستيماتيون_يو_بويلد_يفينت_بوينتس": "pegasource.path_estimation.io.build_event_points",
    "بيجاساورك_مسار_يستيماتيون_يو_حمّل_صحيح_مسار_كسف": "pegasource.path_estimation.io.load_true_path_csv",
    "بيجاساورك_مسار_يستيماتيون_يو_حمّل_وبسيرفاتيونس_كسف": "pegasource.path_estimation.io.load_observations_csv",
    "بيجاساورك_مسار_يستيماتيون_يو_ستوب_صحيح_مسار_فروم_وبسيرفاتيونس": "pegasource.path_estimation.io.stub_true_path_from_observations",
    "بيجاساورك_مسار_يستيماتيون_يو_وبسيرفاتيون_ينو_كسي": "pegasource.path_estimation.io.observation_enu_xy",
}

PEGASOURCE_CONSTS = {
    "بيجاساورك_داتاسيت_كلوستيرينج_داتاسيت_جينيراتور_NUM_ريكوردس": "pegasource.dataset_clustering.dataset_generator.NUM_RECORDS",
    "بيجاساورك_داتاسيت_كلوستيرينج_ديريكت_كلوستيرينج_LIMIT": "pegasource.dataset_clustering.DIRECT_CLUSTERING_LIMIT",
    "بيجاساورك_داتاسيت_كلوستيرينج_فيتش_يفيكسيت_ديفيسيس_كاتيجوريس_URL": "pegasource.dataset_clustering.fetch_ifixit_devices.CATEGORIES_URL",
    "بيجاساورك_داتاسيت_كلوستيرينج_كلوستير_هاردوار_ديريكت_كلوستيرينج_LIMIT": "pegasource.dataset_clustering.cluster_hardware.DIRECT_CLUSTERING_LIMIT",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_COLOR_CELL_سيكتور": "pegasource.path_estimation.plotting_utils.COLOR_CELL_SECTOR",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_COLOR_GPS": "pegasource.path_estimation.plotting_utils.COLOR_GPS",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_COLOR_ونسيرتينتي": "pegasource.path_estimation.plotting_utils.COLOR_UNCERTAINTY",
    "بيجاساورك_مسار_يستيماتيون_بلوتينج_وتيلس_TRUE_PATH_LW": "pegasource.path_estimation.plotting_utils.TRUE_PATH_LW",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_افتراضي_PATH_KIND": "pegasource.path_estimation.generate_synthetic_datasets.DEFAULT_PATH_KIND",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_لوندون_ريفيرينك_LAT_DEG": "pegasource.path_estimation.generate_synthetic_datasets.LONDON_REFERENCE_LAT_DEG",
    "بيجاساورك_مسار_يستيماتيون_جينيرات_سينثيتيك_داتاسيتس_لوندون_ريفيرينك_LON_DEG": "pegasource.path_estimation.generate_synthetic_datasets.LONDON_REFERENCE_LON_DEG",
    "بيجاساورك_مسار_يستيماتيون_جيو_ريفيرينك_لوندون_ريفيرينك_LAT_DEG": "pegasource.path_estimation.geo_reference.LONDON_REFERENCE_LAT_DEG",
    "بيجاساورك_مسار_يستيماتيون_جيو_ريفيرينك_لوندون_ريفيرينك_LON_DEG": "pegasource.path_estimation.geo_reference.LONDON_REFERENCE_LON_DEG",
    "بيجاساورك_مسار_يستيماتيون_شغّل_ميثود_يفالواتيون_افتراضي_ميثودس": "pegasource.path_estimation.run_method_evaluation.DEFAULT_METHODS",
    "بيجاساورك_مسار_يستيماتيون_فيز_COLOR_CELL_سيكتور": "pegasource.path_estimation.viz.COLOR_CELL_SECTOR",
    "بيجاساورك_مسار_يستيماتيون_فيز_COLOR_GPS": "pegasource.path_estimation.viz.COLOR_GPS",
    "بيجاساورك_مسار_يستيماتيون_فيز_COLOR_ونسيرتينتي": "pegasource.path_estimation.viz.COLOR_UNCERTAINTY",
}

IMPORT_MODULES = ['pegasource', 'pegasource.dataset_clustering', 'pegasource.dataset_clustering.cluster_hardware', 'pegasource.dataset_clustering.dataset_generator', 'pegasource.dataset_clustering.fetch_ifixit_devices', 'pegasource.dataset_clustering.prepare_viz_data', 'pegasource.dataset_clustering.server', 'pegasource.geo.distance', 'pegasource.geo.israel_roads', 'pegasource.geo.projection', 'pegasource.path_estimation.evaluate', 'pegasource.path_estimation.generate_synthetic_datasets', 'pegasource.path_estimation.geo_reference', 'pegasource.path_estimation.graph_stitch', 'pegasource.path_estimation.graph_utils', 'pegasource.path_estimation.hmm_map_match', 'pegasource.path_estimation.io', 'pegasource.path_estimation.london_street_path', 'pegasource.path_estimation.method_estimators', 'pegasource.path_estimation.metrics', 'pegasource.path_estimation.nn.dataset', 'pegasource.path_estimation.nn.lstm_model', 'pegasource.path_estimation.nn.transformer_model', 'pegasource.path_estimation.plotting_utils', 'pegasource.path_estimation.run_method_evaluation', 'pegasource.path_estimation.types', 'pegasource.path_estimation.viz', 'pegasource.pcap.patterns', 'pegasource.pcap.reader', 'pegasource.pcap.report', 'pegasource.pcap.stats', 'pegasource.timeseries.auto', 'pegasource.timeseries.models', 'pegasource.timeseries.utils']
IMPORT_CHECK = r"(?<![\w.])(?:pegasource)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

PEGASOURCE_HELP = [
    "# pegasource - مكتبة pegasource للغة APL",
]

_PEGASOURCE_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _pegasource_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in PEGASOURCE_CONSTS:
        return PEGASOURCE_CONSTS[word]
    if word in PEGASOURCE_FUNCS:
        return PEGASOURCE_FUNCS[word] + (open_paren or "")
    return match.group(0)


def PEGASOURCE_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _PEGASOURCE_TOKEN.sub(_pegasource_replace, text)
