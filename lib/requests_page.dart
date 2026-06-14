import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

class RequestsPage extends StatefulWidget {
  const RequestsPage({super.key});

  @override
  State<RequestsPage> createState() => _RequestsPageState();
}

class _RequestsPageState extends State<RequestsPage> {

  List requests = [];
  bool loading = true;

  @override
  void initState() {
    super.initState();
    fetchRequests();
  }

  Future fetchRequests() async {

    final response = await http.get(
      Uri.parse("http://10.238.221.181:5000/requests"),
    );

    if(response.statusCode == 200){

      setState(() {

        requests = jsonDecode(response.body);
        loading = false;

      });

    }

  }

  @override
  Widget build(BuildContext context) {

    return Scaffold(

      appBar: AppBar(
        title: const Text("Blood Requests"),
      ),

      body: loading
          ? const Center(child: CircularProgressIndicator())
          : ListView.builder(

        itemCount: requests.length,

        itemBuilder: (context,index){

          var req = requests[index];

          return Card(

            child: ListTile(

              title: Text(req["blood_group"].toString()),

              subtitle: Text(
                "Units Required: ${req["units_required"]}\n"
                "Status:${req['status']}",
              ),

            ),

          );

        },

      ),

    );

  }
}